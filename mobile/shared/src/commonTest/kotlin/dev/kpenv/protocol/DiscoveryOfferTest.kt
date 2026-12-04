package dev.kpenv.protocol

import kotlin.test.*
class DiscoveryOfferTest {
    private fun txt()=mapOf("v" to "1","pc" to "a".repeat(64),"sid" to "b".repeat(32),"target" to "c".repeat(64),"expires" to "2000000060")
    private fun parse(values:Map<String,String> = txt()) = DiscoveryOffer.parse("kpenv-fixture","192.168.1.20",49152,values,2000000000)
    @Test fun hintUsesExistingTlsContract() {
        val offer=parse()
        assertEquals("kpenv-unlock",Wire.hint(offer.hint().toString()).string("protocol"))
        assertFalse(offer.hint().containsKey("password"))
        assertFalse(offer.hint().containsKey("vault_label"))
    }
    @Test fun rejectsExpiredUnsupportedOrMalformedAnnouncements() {
        for((key,value) in listOf("v" to "2","pc" to "bad","sid" to "bad","target" to "bad","expires" to "2000000000","expires" to "2000000301")) {
            assertFails {parse(txt()+(key to value))}
        }
        assertFails {DiscoveryOffer.parse("name","example.com",49152,txt(),2000000000)}
        assertFails {DiscoveryOffer.parse("name","192.168.1.20",0,txt(),2000000000)}
    }
}
