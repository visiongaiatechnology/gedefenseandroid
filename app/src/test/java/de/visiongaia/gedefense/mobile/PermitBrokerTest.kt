package de.visiongaia.gedefense.mobile

import de.visiongaia.gedefense.mobile.core.PermitBroker
import de.visiongaia.gedefense.mobile.core.PermitDecision
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PermitBrokerTest {
    @Test
    fun authorizedPermitUsesThirtyDayWindow() {
        var clock = 1_000_000L
        val broker = PermitBroker { clock }
        val permit = broker.issue("permit-a", PermitDecision.AUTHORIZED)
        assertEquals(PermitBroker.SCHEMA, permit.schema)
        assertEquals(clock + PermitBroker.AUTHORIZED_TTL_MS, permit.expiresAtMillis)
        assertTrue(broker.validate("permit-a").valid)

        clock += PermitBroker.AUTHORIZED_TTL_MS
        assertFalse(broker.validate("permit-a").valid)
    }

    @Test
    fun toleratedPermitUsesTwentyFourHourWindow() {
        var clock = 5_000L
        val broker = PermitBroker { clock }
        broker.issue("permit-t", PermitDecision.TOLERATED)
        clock += PermitBroker.TOLERATED_TTL_MS - 1L
        assertTrue(broker.validate("permit-t").valid)
        clock += 1L
        assertFalse(broker.validate("permit-t").valid)
    }

    @Test
    fun binaryChangeInvalidatesBoundPermit() {
        val broker = PermitBroker { 1_000L }
        broker.issue("permit-b", PermitDecision.AUTHORIZED, binaryDigest = "sha256:old")
        assertTrue(broker.validate("permit-b", "sha256:old").valid)
        assertEquals(1, broker.invalidateOnBinaryChange("sha256:new"))
        assertFalse(broker.validate("permit-b", "sha256:new").valid)
    }

    @Test
    fun nonSuppressibleRulesAreRejectedAndNeverValid() {
        val broker = PermitBroker { 1_000L }
        var rejected = false
        try {
            broker.issue(
                "permit-bad",
                PermitDecision.ANALYST_MODE,
                suppressibleRules = setOf("MALWARE.TROJAN", "XDR.SELF_TAMPER"),
            )
        } catch (_: IllegalArgumentException) {
            rejected = true
        }
        assertTrue(rejected)
        assertTrue(PermitBroker.isNonSuppressible("malware.ransom"))
        assertTrue(PermitBroker.isNonSuppressible("xdr.self_tamper"))
        assertFalse(PermitBroker.isNonSuppressible("privacy.telemetry"))
    }

    @Test
    fun revokeAndCapacityStayBounded() {
        val broker = PermitBroker { 1_000L }
        repeat(300) { broker.issue("permit-$it", PermitDecision.TOLERATED) }
        assertTrue(broker.activePermits().size <= 256)
        assertTrue(broker.revoke("permit-299"))
        assertFalse(broker.validate("permit-299").valid)
    }
}
