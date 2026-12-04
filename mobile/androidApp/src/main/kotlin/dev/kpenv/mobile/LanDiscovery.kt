package dev.kpenv.mobile

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import android.os.Handler
import android.os.Looper
import dev.kpenv.protocol.DiscoveryOffer
import java.net.Inet4Address
import java.net.InetAddress
import java.security.MessageDigest
import java.util.concurrent.Executor

internal fun discoveryTarget(sid: String,device: String): String =
    MessageDigest.getInstance("SHA-256").digest("kpenv-discovery-v1:$sid:$device".toByteArray(Charsets.US_ASCII)).hex()

/** Foreground-only NSD. No sockets are opened until the user selects an offer. */
class LanDiscovery(context: Context) {
    private val nsd=context.getSystemService(NsdManager::class.java)
    private val handler=Handler(Looper.getMainLooper())
    private val executor=Executor {command->handler.post(command)}
    private var epoch=0
    private var listener:NsdManager.DiscoveryListener?=null
    private val services=mutableMapOf<String,NsdServiceInfo>()
    private val callbacks=mutableMapOf<String,NsdManager.ServiceInfoCallback>()
    private val offers=mutableMapOf<String,DiscoveryOffer>()
    private val deadlines=mutableMapOf<String,Long>()
    private val legacyQueue=ArrayDeque<NsdServiceInfo>()
    private var legacyResolving=false
    private var selfId=""
    private var trusted=setOf<String>()
    private var changed:(List<DiscoveryOffer>)->Unit={}
    private var report:(String)->Unit={}
    private var sweep:Runnable?=null

    fun start(device: String,pairedPcs: Set<String>,onChanged:(List<DiscoveryOffer>)->Unit,onStatus:(String)->Unit) {
        stop()
        selfId=device;trusted=pairedPcs;changed=onChanged;report=onStatus
        val current=epoch
        val discovery=object:NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(type:String) {onMain(current){report("Buscando solicitudes en la red local…")}}
            override fun onDiscoveryStopped(type:String) {}
            override fun onStartDiscoveryFailed(type:String,error:Int) {onMain(current){stop();onStatus("No se pudo buscar en esta red. Usa el QR como alternativa.")}}
            override fun onStopDiscoveryFailed(type:String,error:Int) {}
            override fun onServiceFound(info:NsdServiceInfo) {onMain(current){
                if(info.serviceType.trimEnd('.')!=DiscoveryOffer.SERVICE_TYPE.trimEnd('.') || services.containsKey(info.serviceName) || services.size>=32)return@onMain
                services[info.serviceName]=info
                if(Build.VERSION.SDK_INT>=34) observe(info,current) else {legacyQueue.addLast(info);resolveNext(current)}
            }}
            override fun onServiceLost(info:NsdServiceInfo) {onMain(current){
                services.remove(info.serviceName);offers.remove(info.serviceName);deadlines.remove(info.serviceName)
                if(Build.VERSION.SDK_INT>=34) callbacks.remove(info.serviceName)?.let {runCatching {nsd.unregisterServiceInfoCallback(it)}}
                emit()
            }}
        }
        listener=discovery
        try {nsd.discoverServices(DiscoveryOffer.SERVICE_TYPE,NsdManager.PROTOCOL_DNS_SD,discovery)}
        catch(_:Exception) {stop();onStatus("No se pudo buscar en esta red. Usa el QR como alternativa.");return}
        sweep=object:Runnable {override fun run() {
            if(epoch!=current)return
            val now=android.os.SystemClock.elapsedRealtime()
            val expired=deadlines.filterValues {it<=now}.keys.toList()
            expired.forEach {offers.remove(it);deadlines.remove(it)}
            if(expired.isNotEmpty())emit()
            handler.postDelayed(this,1000)
        }}.also {handler.postDelayed(it,1000)}
    }
    private fun onMain(current:Int,operation:()->Unit) {handler.post {if(current==epoch && listener!=null)operation()}}
    @android.annotation.TargetApi(34)
    private fun observe(info:NsdServiceInfo,current:Int) {
        val callback=object:NsdManager.ServiceInfoCallback {
            override fun onServiceInfoCallbackRegistrationFailed(errorCode:Int) {onMain(current){callbacks.remove(info.serviceName);services.remove(info.serviceName)}}
            override fun onServiceUpdated(updated:NsdServiceInfo) {onMain(current){
                if(callbacks[info.serviceName]===this)update(info.serviceName,updated)
            }}
            override fun onServiceLost() {onMain(current){offers.remove(info.serviceName);deadlines.remove(info.serviceName);emit()}}
            override fun onServiceInfoCallbackUnregistered() {}
        }
        callbacks[info.serviceName]=callback
        try {nsd.registerServiceInfoCallback(info,executor,callback)}
        catch(_:Exception) {callbacks.remove(info.serviceName);services.remove(info.serviceName)}
    }
    @Suppress("DEPRECATION")
    private fun resolveNext(current:Int) {
        if(legacyResolving || current!=epoch || listener==null)return
        while(legacyQueue.isNotEmpty()) {
            val info=legacyQueue.removeFirst()
            if(!services.containsKey(info.serviceName))continue
            legacyResolving=true
            val callback=object:NsdManager.ResolveListener {
                override fun onResolveFailed(service:NsdServiceInfo,error:Int) {onMain(current){legacyResolving=false;services.remove(info.serviceName);resolveNext(current)}}
                override fun onServiceResolved(resolved:NsdServiceInfo) {onMain(current){
                    legacyResolving=false
                    if(services.containsKey(info.serviceName))update(info.serviceName,resolved)
                    resolveNext(current)
                }}
            }
            try {nsd.resolveService(info,callback)}
            catch(_:Exception) {legacyResolving=false;services.remove(info.serviceName);continue}
            return
        }
    }
    private fun update(name:String,info:NsdServiceInfo) {
        fun discard() {deadlines.remove(name);if(offers.remove(name)!=null)emit()}
        val txt=runCatching {info.attributes.mapValues {(_,value)->value.decodeToString(throwOnInvalidSequence=true)}}.getOrNull() ?: run {discard();return}
        @Suppress("DEPRECATION")
        val addresses=if(Build.VERSION.SDK_INT>=34) info.hostAddresses else listOfNotNull(info.host)
        val host=addresses.filter(::privateLan).sortedBy {if(it is Inet4Address)0 else 1}.firstOrNull()?.hostAddress?.substringBefore('%') ?: run {discard();return}
        val offer=runCatching {DiscoveryOffer.parse(name,host,info.port,txt,System.currentTimeMillis()/1000)}.getOrNull() ?: run {discard();return}
        if(offer.pc !in trusted || offer.target!=discoveryTarget(offer.sid,selfId)) {discard();return}
        val deadline=android.os.SystemClock.elapsedRealtime()+(offer.expiresEpochSeconds-System.currentTimeMillis()/1000).coerceIn(0,300)*1000
        deadlines[name]=minOf(deadlines[name] ?: deadline,deadline)
        offers[name]=offer
        emit()
    }
    private fun privateLan(ip:InetAddress):Boolean = !ip.isLoopbackAddress && !ip.isAnyLocalAddress &&
        (ip.isSiteLocalAddress || (ip.address.size==16 && (ip.address[0].toInt() and 0xfe)==0xfc))
    private fun emit() {changed(offers.values.sortedBy {it.serviceName})}
    fun stop() {
        epoch++
        sweep?.let(handler::removeCallbacks);sweep=null
        listener?.let {runCatching {nsd.stopServiceDiscovery(it)}};listener=null
        if(Build.VERSION.SDK_INT>=34) callbacks.values.toList().forEach {runCatching {nsd.unregisterServiceInfoCallback(it)}}
        callbacks.clear();services.clear();offers.clear();deadlines.clear();legacyQueue.clear();legacyResolving=false
        changed(emptyList())
        changed={};report={}
    }
}
