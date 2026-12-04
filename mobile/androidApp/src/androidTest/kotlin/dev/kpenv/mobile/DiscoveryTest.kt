package dev.kpenv.mobile

import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.kpenv.protocol.DiscoveryOffer
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

@RunWith(AndroidJUnit4::class)
class DiscoveryTest {
    @Test fun targetTagMatchesRustFixture() {
        val expected=InstrumentationRegistry.getInstrumentation().context.assets.open("discovery-target.txt").bufferedReader().use {it.readText().trim()}
        assertEquals(expected,discoveryTarget("b".repeat(32),"c".repeat(64)))
    }
    @Test fun resolvesOnlyThePairedPcAndIntendedDeviceAndStops() {
        val instrumentation=InstrumentationRegistry.getInstrumentation()
        val context=instrumentation.targetContext
        val nsd=context.getSystemService(NsdManager::class.java)
        val device="c".repeat(64);val pc="a".repeat(64);val sid=java.util.UUID.randomUUID().toString().replace("-","")
        val found=CountDownLatch(1);val registered=CountDownLatch(1)
        val discovery=LanDiscovery(context)
        val seen=java.util.concurrent.CopyOnWriteArrayList<DiscoveryOffer>()
        val info=NsdServiceInfo().apply {
            serviceName="kpenv-$sid";serviceType=DiscoveryOffer.SERVICE_TYPE;port=49152
            // Platform mDNS resolves the advertised LAN host; no connection is made.
            setAttribute("v","1");setAttribute("pc",pc);setAttribute("sid",sid)
            setAttribute("target",discoveryTarget(sid,device));setAttribute("expires",(System.currentTimeMillis()/1000+60).toString())
        }
        val listener=object:NsdManager.RegistrationListener {
            override fun onServiceRegistered(info:NsdServiceInfo){registered.countDown()}
            override fun onRegistrationFailed(info:NsdServiceInfo,code:Int){registered.countDown()}
            override fun onServiceUnregistered(info:NsdServiceInfo){}
            override fun onUnregistrationFailed(info:NsdServiceInfo,code:Int){}
        }
        try {
            instrumentation.runOnMainSync {discovery.start(device,setOf(pc),{offers->seen.clear();seen.addAll(offers);if(offers.any {it.sid==sid})found.countDown()},{})}
            nsd.registerService(info,NsdManager.PROTOCOL_DNS_SD,listener)
            assertTrue(registered.await(10,TimeUnit.SECONDS))
            assertTrue("NSD did not resolve the local test service",found.await(15,TimeUnit.SECONDS))
            assertTrue(seen.any {it.pc==pc && it.sid==sid})
            instrumentation.runOnMainSync {discovery.stop()}
            assertTrue("stop must clear all visible offers",seen.isEmpty())
            val wrong=CountDownLatch(1)
            instrumentation.runOnMainSync {discovery.start("d".repeat(64),setOf(pc),{if(it.any {o->o.sid==sid})wrong.countDown()},{})}
            assertFalse("Service for a different device was exposed",wrong.await(2,TimeUnit.SECONDS))
            val unknown=CountDownLatch(1)
            instrumentation.runOnMainSync {discovery.start(device,setOf("e".repeat(64)),{if(it.any {o->o.sid==sid})unknown.countDown()},{})}
            assertFalse("Unpaired PC was exposed",unknown.await(2,TimeUnit.SECONDS))
        } finally {
            instrumentation.runOnMainSync {discovery.stop()}
            runCatching {nsd.unregisterService(listener)}
        }
    }
}
