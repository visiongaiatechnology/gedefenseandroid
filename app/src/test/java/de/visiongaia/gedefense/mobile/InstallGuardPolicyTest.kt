package de.visiongaia.gedefense.mobile

import org.junit.Assert.assertEquals
import org.junit.Test

class InstallGuardPolicyTest {
    private fun input(
        resultAvailable: Boolean = true,
        blockThreat: Boolean = false,
        correlateThreat: Boolean = false,
        signerAvailable: Boolean = true,
        signerContinuity: Boolean = true,
        approvalStale: Boolean = false,
        risk: InstallFastRisk = InstallFastRisk.LOW,
    ) = InstallFastPolicyInput(
        resultAvailable,
        blockThreat,
        correlateThreat,
        signerAvailable,
        signerContinuity,
        approvalStale,
        risk,
    )

    @Test
    fun unavailableResultAlwaysHolds() {
        assertEquals(InstallFastVerdict.HOLD_FOR_DEEP, InstallGuardPolicy.fastVerdict(input(resultAvailable = false)))
    }

    @Test
    fun blockingThreatAndSevereRiskBlock() {
        assertEquals(InstallFastVerdict.BLOCK, InstallGuardPolicy.fastVerdict(input(blockThreat = true)))
        assertEquals(
            InstallFastVerdict.BLOCK,
            InstallGuardPolicy.fastVerdict(input(risk = InstallFastRisk.SEVERE)),
        )
    }

    @Test
    fun signerAndCorrelationUncertaintyHold() {
        assertEquals(
            InstallFastVerdict.HOLD_FOR_DEEP,
            InstallGuardPolicy.fastVerdict(input(signerAvailable = false)),
        )
        assertEquals(
            InstallFastVerdict.HOLD_FOR_DEEP,
            InstallGuardPolicy.fastVerdict(input(signerContinuity = false)),
        )
        assertEquals(
            InstallFastVerdict.HOLD_FOR_DEEP,
            InstallGuardPolicy.fastVerdict(input(correlateThreat = true)),
        )
    }

    @Test
    fun reviewRiskAndStaleApprovalHold() {
        assertEquals(
            InstallFastVerdict.HOLD_FOR_DEEP,
            InstallGuardPolicy.fastVerdict(input(risk = InstallFastRisk.REVIEW)),
        )
        assertEquals(
            InstallFastVerdict.HOLD_FOR_DEEP,
            InstallGuardPolicy.fastVerdict(input(approvalStale = true)),
        )
    }

    @Test
    fun cleanKnownUpdateReleasesOnlyPendingDeep() {
        assertEquals(
            InstallFastVerdict.RELEASE_PENDING_DEEP,
            InstallGuardPolicy.fastVerdict(input()),
        )
    }

    @Test
    fun highRiskHoldsEvenWhenEverythingElseIsClean() {
        assertEquals(
            InstallFastVerdict.HOLD_FOR_DEEP,
            InstallGuardPolicy.fastVerdict(input(risk = InstallFastRisk.HIGH)),
        )
    }
}
