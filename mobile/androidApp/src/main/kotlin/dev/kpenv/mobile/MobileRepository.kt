package dev.kpenv.mobile

import android.content.Context
import dev.kpenv.protocol.*
import kotlinx.serialization.json.*

data class Pc(val id: String, val label: String)
data class Vault(val pc: String, val id: String, val label: String) {
    val credential: CredentialId get() = CredentialId(pc,id)
}
class MobileRepository(context: Context) {
    private val prefs=context.getSharedPreferences("pairings-v1",Context.MODE_PRIVATE)
    fun pcs(): List<Pc> = prefs.all.filterKeys { it.startsWith("pc:") }
        .map { Pc(it.key.removePrefix("pc:"),it.value as String) }
    fun trusted(id: String) = pcs().any { it.id==id }
    fun addPc(id: String,label: String) { require(label.isNotBlank() && label.length<=80 && label.none { it.isISOControl() }); check(prefs.edit().putString("pc:$id",label).commit()) }
    fun removePc(id: String) { check(prefs.edit().remove("pc:$id").commit()) }
    fun vaults(): List<Vault> = prefs.all.filterKeys { it.startsWith("vault:") }.map {
        val o=Json.parseToJsonElement(it.value as String).jsonObject
        Vault(o.string("pc"),o.string("id"),o.string("label"))
    }
    fun addVault(v: Vault) {
        require(trusted(v.pc))
        val o=buildJsonObject { put("pc",v.pc);put("id",v.id);put("label",v.label) }
        check(prefs.edit().putString("vault:${v.credential.storageId}",o.toString()).commit())
    }
    fun removeVault(v: Vault) { check(prefs.edit().remove("vault:${v.credential.storageId}").commit()) }
}
