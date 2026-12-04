package dev.kpenv.protocol
import kotlin.test.*
import kotlinx.serialization.json.*
class FixtureTest {
    @Test fun pairingNameIsOptionalAndValidated() {
        val base = """{"protocol":"kpenv-pair","version":1,"pc_spki_sha256":"${"a".repeat(64)}","host":"127.0.0.1","port":1234,"pairing_token":"${"b".repeat(64)}""""
        assertEquals("Oficina", Wire.hint("$base,\"pc_label\":\"Oficina\"}").string("pc_label"))
        Wire.hint("$base}")
        assertFails { Wire.hint("$base,\"pc_label\":\"\"}") }
        assertFails { Wire.hint("$base,\"pc_label\":\"bad\\nname\"}") }
        assertFails { Wire.hint("$base,\"unknown\":1}") }
    }
    @Test fun rustKotlinFixtures() {
        val input = javaClass.classLoader!!.getResourceAsStream("fixtures.jsonl")!!
        input.bufferedReader().useLines { lines -> lines.forEach {
            val c=Json.parseToJsonElement(it).jsonObject
            val valid=c["valid"]!!.jsonPrimitive.boolean
            val bytes=c.string("message").encodeToByteArray()
            assertEquals(valid, runCatching { Wire.decode(bytes) }.isSuccess)
        } }
    }
    @Test fun frameBounds() {
        assertFails { Wire.length(byteArrayOf(-1,-1,-1,-1)) }
        assertFails { Wire.length(byteArrayOf(0,0,0,0)) }
        assertEquals(16384,Wire.length(byteArrayOf(0,0,64,0)))
    }
}
