/*
 * Copyright (C) 2026 The GPSTest contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.android.gpstest.library.data

import android.content.SharedPreferences
import com.android.gpstest.library.osnma.Bits
import com.android.gpstest.library.osnma.Cpks
import com.android.gpstest.library.osnma.Crc24q
import com.android.gpstest.library.osnma.Gst
import com.android.gpstest.library.osnma.InavPage
import com.android.gpstest.library.osnma.KeySource
import com.android.gpstest.library.osnma.MerkleTree
import com.android.gpstest.library.osnma.NavDataStore
import com.android.gpstest.library.osnma.NmaStatus
import com.android.gpstest.library.osnma.OsnmaEvent
import com.android.gpstest.library.osnma.OsnmaStatus
import com.android.gpstest.library.osnma.TestVectors
import com.android.gpstest.library.util.PreferenceUtils
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.AbstractExecutorService
import java.util.concurrent.Callable
import java.util.concurrent.Delayed
import java.util.concurrent.FutureTask
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

/**
 * Pure-JVM lifecycle tests for [OsnmaRepository] persistence: Alert Message handling without
 * self-reset, race-free and deterministic "Forget OSNMA keys" resets, save throttle behavior,
 * and immediate flush when GNSS tracking stops.
 */
class OsnmaRepositoryNavDataTest {

    private val prefKeys = OsnmaKeyStore.PrefKeys(
        merkleRoot = "osnma_merkle_root",
        revokedMerkleRoot = "osnma_revoked_merkle_root",
        publicKeys = "osnma_public_keys",
        teslaKey = "osnma_tesla_key",
        dsm = "osnma_dsm",
        navData = "osnma_nav_data",
        clearEpoch = "osnma_clear_epoch"
    )

    private val sampleNavData: String by lazy { buildValidSampleNavData(BASE_SF) }

    private inner class Harness(
        val prefs: SharedPreferences = FakeSharedPreferences(),
        initialElapsedMillis: Long = 1_000L,
        initialUtcMillis: Long = gstToUtcMillis(BASE_SF.addSeconds(1)),
        val keys: OsnmaKeyStore.PrefKeys
    ) {
        var elapsedMillis: Long = initialElapsedMillis
        var utcMillis: Long = initialUtcMillis
        val executor = ManualScheduledExecutor()

        val repository = OsnmaRepository(
            prefs = prefs,
            prefKeys = keys,
            osnmaEnabledKey = "osnma_enabled",
            inavSeenKey = "osnma_inav_seen",
            executor = executor,
            elapsedRealtimeMillis = { elapsedMillis },
            utcMillis = { utcMillis },
            observationPrefsProvider = { null },
            logDebug = {},
            logInfo = {},
            logWarn = {}
        )

        fun advanceToGst(gst: Gst) {
            val deltaMillis = (gst.totalSeconds - BASE_SF.totalSeconds) * 1_000L
            elapsedMillis = deltaMillis
            utcMillis = gstToUtcMillis(gst)
        }

        fun submitPage(svid: Int, gst: Gst, page: InavPage) {
            advanceToGst(gst)
            repository.submitGalileoMessage(
                svid = svid,
                data = page.toByteArray(),
                parityPassed = true,
                arrival = elapsedMillis,
                wallClock = utcMillis
            )
        }

        fun feedPage(svid: Int, gst: Gst, page: InavPage) {
            submitPage(svid, gst, page)
            executor.drain()
        }

        fun feedCedWords(
            svid: Int,
            subframe: Gst,
            iod: Int,
            seed: Int,
            includeWt5: Boolean = true
        ) {
            val words = buildCedWords(iod = iod, seed = seed, wt5Gst = subframe.addSeconds(25))
            // Galileo OS SIS ICD Table 42 slots: WT2=0 (+1s), WT4=1 (+3s), WT1=10 (+21s),
            // WT3=11 (+23s), WT5=12 (+25s)
            feedPage(svid, subframe.addSeconds(1), buildNominalPage(words[1])) // WT 2
            feedPage(svid, subframe.addSeconds(3), buildNominalPage(words[3])) // WT 4
            feedPage(svid, subframe.addSeconds(21), buildNominalPage(words[0])) // WT 1
            feedPage(svid, subframe.addSeconds(23), buildNominalPage(words[2])) // WT 3
            if (includeWt5) {
                feedPage(svid, subframe.addSeconds(25), buildNominalPage(words[4])) // WT 5
            }
        }
    }

    // ------------------------------------------------------------------------------------------
    // 1. Alert Message preserves Phase.ALERT & event log (no self-reset)
    // ------------------------------------------------------------------------------------------

    @Test
    fun alertMessage_withoutStoredPublicKey_preservesAlertPhaseAndEventLog() {
        val (alertRoot, alertPkr) = buildSyntheticAlertDsmPkr()
        val prefs = FakeSharedPreferences()
        val startUtc = gstToUtcMillis(BASE_SF.addSeconds(1))
        prefs.edit()
            .putString(prefKeys.merkleRoot, Bits.toHex(alertRoot))
            .apply()
        OsnmaKeyStore.saveNavData(prefs, prefKeys, sampleNavData, startUtc)

        val h = Harness(prefs = prefs, initialUtcMillis = startUtc, keys = prefKeys)
        h.executor.drain()

        // Establish engine first so lastSavedNavData is populated from prefs
        h.feedPage(1, BASE_SF.addSeconds(1), buildWordType0Page(BASE_SF.addSeconds(1)))
        assertTrue(prefs.contains(prefKeys.navData))
        assertFalse(OsnmaKeyStore.isRevoked(prefs, prefKeys))

        // Feed Merkle-verified Alert DSM-PKR (13 blocks) in chronological page order
        feedAlertDsmPkr(h, BASE_SF.addSubframes(1), alertPkr)

        assertFalse(prefs.contains(prefKeys.navData))
        assertTrue(OsnmaKeyStore.isRevoked(prefs, prefKeys))
        assertEquals(0L, OsnmaKeyStore.clearEpoch(prefs, prefKeys))

        val uiState = h.repository.state.value
        assertTrue(uiState.keysRevoked)
        val status = uiState.status
        assertNotNull(status)
        assertTrue(status!!.alertMessage)
        assertEquals(OsnmaStatus.Phase.ALERT, status.phase)
        assertTrue(
            "Expected Alert Message ERROR event to remain in event log, got ${status.events}",
            status.events.any {
                it.type == OsnmaEvent.Type.ERROR && it.message.contains("Alert Message")
            }
        )
    }

    @Test
    fun alertMessage_withStoredNonBuiltInPublicKey_preservesAlertPhaseAndRecoversOnImport() {
        val (alertRoot, alertPkr) = buildSyntheticAlertDsmPkr()
        val prefs = FakeSharedPreferences()
        val startUtc = gstToUtcMillis(BASE_SF.addSeconds(1))
        prefs.edit()
            .putString(prefKeys.merkleRoot, Bits.toHex(alertRoot))
            .apply()
        OsnmaKeyStore.savePublicKey(prefs, prefKeys, TestVectors.publicKey1(KeySource.IMPORTED))
        OsnmaKeyStore.saveNavData(prefs, prefKeys, sampleNavData, startUtc)

        val h = Harness(prefs = prefs, initialUtcMillis = startUtc, keys = prefKeys)
        h.executor.drain()

        // Establish engine with both stored public key and saved navData
        h.feedPage(1, BASE_SF.addSeconds(1), buildWordType0Page(BASE_SF.addSeconds(1)))
        assertTrue(prefs.contains(prefKeys.publicKeys))
        assertTrue(prefs.contains(prefKeys.navData))

        // Alert Message revokes publicKeys (firing prefListener -> applyStoredKeys) and navData
        feedAlertDsmPkr(h, BASE_SF.addSubframes(1), alertPkr)

        assertFalse(prefs.contains(prefKeys.navData))
        assertFalse(prefs.contains(prefKeys.publicKeys))
        assertTrue(OsnmaKeyStore.isRevoked(prefs, prefKeys))

        val alertState = h.repository.state.value
        assertTrue(alertState.keysRevoked)
        val alertStatus = alertState.status
        assertNotNull(alertStatus)
        assertTrue(alertStatus!!.alertMessage)
        assertEquals(OsnmaStatus.Phase.ALERT, alertStatus.phase)
        assertTrue(
            "Expected Alert Message ERROR event to survive publicKeys removal callback",
            alertStatus.events.any {
                it.type == OsnmaEvent.Type.ERROR && it.message.contains("Alert Message")
            }
        )

        // Importing new key material after the alert clears revocation and resets the alerted
        // engine so the new Merkle root and public key take effect
        OsnmaKeyStore.import(
            prefs,
            prefKeys,
            TestVectors.resource("OSNMA_MerkleTree_test_vectors_1.xml"),
            "OSNMA_MerkleTree_test_vectors_1.xml"
        )
        h.executor.drain()

        assertFalse(OsnmaKeyStore.isRevoked(prefs, prefKeys))
        assertFalse(h.repository.state.value.keysRevoked)
        assertNull(h.repository.state.value.status)

        // Feeding a post-import page creates a clean non-alerted engine using the imported root
        val postImportGst = BASE_SF.addSubframes(3).addSeconds(1)
        h.feedPage(1, postImportGst, buildWordType0Page(postImportGst))
        val recoveredStatus = h.repository.state.value.status
        assertNotNull(recoveredStatus)
        assertFalse(recoveredStatus!!.alertMessage)
        assertTrue(recoveredStatus.merkleRootLoaded)
    }

    // ------------------------------------------------------------------------------------------
    // 2. "Forget OSNMA keys" race & deterministic reset tests
    // ------------------------------------------------------------------------------------------

    @Test
    fun forgetOsnmaKeys_raceWithQueuedProcessTask_doesNotResurrectNavData() {
        val h = Harness(keys = prefKeys)
        h.executor.drain()

        // Time anchor at t = 1 s, then complete sat 11 CED at t = 25 s -> immediately persisted
        h.feedPage(1, BASE_SF.addSeconds(1), buildWordType0Page(BASE_SF.addSeconds(1)))
        h.feedCedWords(svid = 11, subframe = BASE_SF, iod = 10, seed = 0x10)
        assertTrue(h.prefs.contains(prefKeys.navData))

        // Complete sat 12 CED at t = 55 s (inside 60 s throttle from t = 25 s)
        val sf1 = BASE_SF.addSubframes(1)
        h.feedCedWords(svid = 12, subframe = sf1, iod = 20, seed = 0x20)

        // At t = 87 s (> 60 s after t = 25 s), queue a process() task that WOULD persist
        // navData (now containing sat 11 + sat 12) when executed — do NOT drain yet!
        val triggerGst = BASE_SF.addSeconds(87)
        h.submitPage(1, triggerGst, buildWordType0Page(triggerGst))

        // Simulate user tapping "Forget OSNMA keys" on the main thread BEFORE executor drains
        OsnmaKeyStore.clear(h.prefs, prefKeys)
        assertEquals(1L, OsnmaKeyStore.clearEpoch(h.prefs, prefKeys))

        // Now drain the already-queued process() task AND the prefListener task
        h.executor.drain()

        assertFalse(
            "Cleared osnma_nav_data must not be resurrected by queued pre-clear process()",
            h.prefs.contains(prefKeys.navData)
        )
        assertNull(OsnmaKeyStore.navData(h.prefs, prefKeys, h.utcMillis))
        assertNull(h.repository.state.value.status)
        assertEquals(0L, h.repository.state.value.inavPagesReceived)

        // Subsequent post-clear pages operate normally on a clean engine without resurrecting
        // pre-clear satellites (11, 12)
        val sf3 = BASE_SF.addSubframes(3)
        h.feedPage(1, sf3.addSeconds(1), buildWordType0Page(sf3.addSeconds(1)))
        h.feedCedWords(svid = 13, subframe = sf3, iod = 30, seed = 0x30)
        val postClear = OsnmaKeyStore.navData(h.prefs, prefKeys, h.utcMillis)
        assertNotNull(postClear)
        assertEquals(setOf(13), exportedSvns(postClear!!))
    }

    @Test
    fun forgetOsnmaKeys_toctouBetweenEpochCheckAndWrite_doesNotResurrectNavData() {
        var revokedReadsRemaining = 0
        var clearTriggered = false
        val prefs = FakeSharedPreferences()
        val interceptingPrefs = object : SharedPreferences by prefs {
            override fun getString(key: String?, defValue: String?): String? {
                val result = prefs.getString(key, defValue)
                // On WT 5, saveDsm checks isRevoked (read #1), then saveNavData passes
                // hasExternalClear() and checks isRevoked (read #2) right before exportNavData()
                // and OsnmaKeyStore.saveNavDataIfEpoch(). Fire clear() on read #2 so the TOCTOU
                // window inside saveNavData() itself is exercised.
                if (revokedReadsRemaining > 0 && key == prefKeys.revokedMerkleRoot) {
                    revokedReadsRemaining--
                    if (revokedReadsRemaining == 0) {
                        clearTriggered = true
                        OsnmaKeyStore.clear(prefs, prefKeys)
                    }
                }
                return result
            }
        }

        val h = Harness(prefs = interceptingPrefs, keys = prefKeys)
        h.executor.drain()

        h.feedPage(1, BASE_SF.addSeconds(1), buildWordType0Page(BASE_SF.addSeconds(1)))
        // Feed WT 2, 4, 1, 3 first so WT 5 completes the CED block and enters saveNavData()
        h.feedCedWords(svid = 11, subframe = BASE_SF, iod = 10, seed = 0x10, includeWt5 = false)
        assertFalse(prefs.contains(prefKeys.navData))

        val wt5 = buildCedWords(iod = 10, seed = 0x10, wt5Gst = BASE_SF.addSeconds(25))[4]
        revokedReadsRemaining = 2
        h.feedPage(11, BASE_SF.addSeconds(25), buildNominalPage(wt5))

        assertTrue("Expected in-flight clear() hook to trigger inside saveNavData", clearTriggered)
        assertEquals(1L, OsnmaKeyStore.clearEpoch(prefs, prefKeys))
        assertFalse(
            "In-flight TOCTOU clear must prevent saveNavDataIfEpoch from resurrecting navData",
            prefs.contains(prefKeys.navData)
        )
        assertNull(OsnmaKeyStore.navData(prefs, prefKeys, h.utcMillis))
        assertNull(h.repository.state.value.status)
    }

    @Test
    fun forgetOsnmaKeys_beforeAnyNavDataSaved_resetsEngineAndDropsInMemoryCed() {
        val prefs = FakeSharedPreferences()
        PreferenceUtils.saveTrackingStarted(true, prefs)
        val h = Harness(prefs = prefs, keys = prefKeys)
        h.executor.drain()

        // Built-in keys only; feed WT 0 + WT 1..4 (partial CED in memory, navData absent)
        h.feedPage(1, BASE_SF.addSeconds(1), buildWordType0Page(BASE_SF.addSeconds(1)))
        h.feedCedWords(svid = 11, subframe = BASE_SF, iod = 10, seed = 0x10, includeWt5 = false)
        assertFalse(prefs.contains(prefKeys.navData))
        assertNotNull(h.repository.state.value.status)
        assertTrue(h.repository.state.value.inavPagesReceived >= 5L)

        // Forget OSNMA keys while osnma_nav_data is absent from prefs
        OsnmaKeyStore.clear(prefs, prefKeys)
        h.executor.drain()

        assertNull(h.repository.state.value.status)
        assertEquals(0L, h.repository.state.value.inavPagesReceived)

        // Feeding only WT 5 afterward and stopping tracking must NOT complete/save the pre-clear
        // WT 1..4 words (proving the engine's NavDataStore was reset)
        val wt5 = buildCedWords(iod = 10, seed = 0x10, wt5Gst = BASE_SF.addSeconds(25))[4]
        h.feedPage(11, BASE_SF.addSeconds(25), buildNominalPage(wt5))
        PreferenceUtils.saveTrackingStarted(false, prefs)
        h.executor.drain()

        assertFalse(prefs.contains(prefKeys.navData))
    }

    @Test
    fun forgetOsnmaKeys_withExpiredStoredNavData_resetsEngineDeterministically() {
        val prefs = FakeSharedPreferences()
        PreferenceUtils.saveTrackingStarted(true, prefs)
        val startUtc = gstToUtcMillis(BASE_SF.addSeconds(1))
        // Save navData that is > 4 hours old (expired -> newEngine() sets lastSavedNavData = "")
        val expiredSavedAt = startUtc - OsnmaKeyStore.MAX_NAV_DATA_AGE_MILLIS - 60_000L
        OsnmaKeyStore.saveNavData(prefs, prefKeys, sampleNavData, expiredSavedAt)
        assertTrue(prefs.contains(prefKeys.navData))
        assertNull(OsnmaKeyStore.navData(prefs, prefKeys, startUtc))

        val h = Harness(prefs = prefs, initialUtcMillis = startUtc, keys = prefKeys)
        h.executor.drain()

        // Built-in keys only; load live pages & WT 1..4 into engine while navData remains expired
        h.feedPage(1, BASE_SF.addSeconds(1), buildWordType0Page(BASE_SF.addSeconds(1)))
        h.feedCedWords(svid = 11, subframe = BASE_SF, iod = 10, seed = 0x10, includeWt5 = false)
        assertNotNull(h.repository.state.value.status)
        assertTrue(prefs.contains(prefKeys.navData))

        // Forget OSNMA keys must still reset the engine even though lastSavedNavData was ""
        OsnmaKeyStore.clear(prefs, prefKeys)
        h.executor.drain()

        assertFalse(prefs.contains(prefKeys.navData))
        assertNull(h.repository.state.value.status)
        assertEquals(0L, h.repository.state.value.inavPagesReceived)

        // Pre-clear WT 1..4 words must not survive to be completed by WT 5
        val wt5 = buildCedWords(iod = 10, seed = 0x10, wt5Gst = BASE_SF.addSeconds(25))[4]
        h.feedPage(11, BASE_SF.addSeconds(25), buildNominalPage(wt5))
        PreferenceUtils.saveTrackingStarted(false, prefs)
        h.executor.drain()

        assertFalse(prefs.contains(prefKeys.navData))
    }

    // ------------------------------------------------------------------------------------------
    // 3. Page-1 empty export does not burn 60 s throttle
    // ------------------------------------------------------------------------------------------

    @Test
    fun saveNavData_page1EmptyExportDoesNotBurnThrottle_thenThrottles60s() {
        val h = Harness(keys = prefKeys)
        h.executor.drain()

        // Page 1 at t = 1 s: no complete CED yet -> exportNavData() is "" and must NOT start 60 s
        // throttle timer
        h.feedPage(1, BASE_SF.addSeconds(1), buildWordType0Page(BASE_SF.addSeconds(1)))
        assertFalse(h.prefs.contains(prefKeys.navData))

        // Complete WT 1..5 for sat 11 at t = 25 s -> persisted immediately!
        h.feedCedWords(svid = 11, subframe = BASE_SF, iod = 10, seed = 0x10)
        val savedAt25s = OsnmaKeyStore.navData(h.prefs, prefKeys, h.utcMillis)
        assertNotNull("Expected first complete CED to persist immediately at t=25s", savedAt25s)
        assertEquals(setOf(11), exportedSvns(savedAt25s!!))

        // Complete WT 1..5 for sat 12 at t = 55 s (30 s after first save) -> throttled
        val sf1 = BASE_SF.addSubframes(1)
        h.feedCedWords(svid = 12, subframe = sf1, iod = 20, seed = 0x20)
        val savedAt55s = OsnmaKeyStore.navData(h.prefs, prefKeys, h.utcMillis)
        assertEquals(savedAt25s, savedAt55s)
        assertEquals(setOf(11), exportedSvns(savedAt55s!!))

        // Feed a page at t = 87 s (62 s after t = 25 s, past 60 s throttle) -> persisted now
        val gstAt87s = BASE_SF.addSeconds(87)
        h.feedPage(1, gstAt87s, buildWordType0Page(gstAt87s))
        val savedAt87s = OsnmaKeyStore.navData(h.prefs, prefKeys, h.utcMillis)
        assertNotNull(savedAt87s)
        assertEquals(setOf(11, 12), exportedSvns(savedAt87s!!))
    }

    // ------------------------------------------------------------------------------------------
    // 4. Tracking-stop immediate flush
    // ------------------------------------------------------------------------------------------

    @Test
    fun trackingStop_flushesThrottledNavDataImmediately() {
        val prefs = FakeSharedPreferences()
        PreferenceUtils.saveTrackingStarted(true, prefs)
        val h = Harness(prefs = prefs, keys = prefKeys)
        h.executor.drain()

        // Complete sat 11 at t = 25 s (saved immediately, starting the 60 s throttle window)
        h.feedPage(1, BASE_SF.addSeconds(1), buildWordType0Page(BASE_SF.addSeconds(1)))
        h.feedCedWords(svid = 11, subframe = BASE_SF, iod = 10, seed = 0x10)
        val initialSaved = OsnmaKeyStore.navData(prefs, prefKeys, h.utcMillis)
        assertEquals(setOf(11), exportedSvns(initialSaved!!))

        // Complete sat 12 at t = 55 s (inside 60 s throttle -> not yet written to prefs)
        val sf1 = BASE_SF.addSubframes(1)
        h.feedCedWords(svid = 12, subframe = sf1, iod = 20, seed = 0x20)
        assertEquals(setOf(11), exportedSvns(OsnmaKeyStore.navData(prefs, prefKeys, h.utcMillis)!!))

        // Stop tracking at t = 57 s (still inside 60 s throttle, nowhere near 10 min gap) ->
        // must flush immediately
        h.advanceToGst(BASE_SF.addSeconds(57))
        PreferenceUtils.saveTrackingStarted(false, prefs)
        h.executor.drain()

        val flushed = OsnmaKeyStore.navData(prefs, prefKeys, h.utcMillis)
        assertNotNull(flushed)
        assertEquals(setOf(11, 12), exportedSvns(flushed!!))
    }

    // ------------------------------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------------------------------

    private fun feedAlertDsmPkr(h: Harness, alertSf: Gst, alertPkr: ByteArray) {
        val nmaHeader = ((NmaStatus.OPERATIONAL.ordinal shl 6) or (1 shl 4) or
            (Cpks.NOMINAL.ordinal shl 1)).toByte()
        // Non-zero MACK placeholder ensures osnmaEmpty is false even when HKROOT bytes are 0x00
        val nonZeroMack = byteArrayOf(0, 0, 0, 1)
        for (pageIdx in 0 until 15) {
            val gst = alertSf.addSeconds(1 + 2 * pageIdx)
            val word = buildWordType0(gst)
            for (blockId in 0 until 13) {
                val svid = blockId + 1
                val hkrootByte = when (pageIdx) {
                    0 -> nmaHeader
                    1 -> ((12 shl 4) or blockId).toByte()
                    else -> alertPkr[blockId * 13 + (pageIdx - 2)]
                }
                h.feedPage(svid, gst, buildNominalPage(word, hkrootByte, nonZeroMack))
            }
        }
    }

    private fun exportedSvns(exported: String): Set<Int> {
        if (exported.isBlank()) return emptySet()
        return exported.split(';')
            .filter { it.isNotBlank() }
            .map { it.substringBefore('@').toInt() }
            .toSet()
    }

    private fun buildValidSampleNavData(subframe: Gst): String {
        val store = NavDataStore()
        buildCedWords(iod = 42, seed = 0x15, wt5Gst = subframe.addSeconds(25))
            .forEach { store.feed(11, subframe, it) }
        buildCedWords(iod = 77, seed = 0x30, wt5Gst = subframe.addSeconds(25))
            .forEach { store.feed(12, subframe, it) }
        return store.exportNavData(subframe)
    }

    private fun buildWordType0Page(gst: Gst): InavPage =
        buildNominalPage(buildWordType0(gst))

    private fun buildWordType0(gst: Gst): ByteArray =
        ByteArray(16).also { w ->
            Bits.write(w, 0, 6, 0L)
            Bits.write(w, 6, 2, 2L) // Time field = '10' -> carries WN and TOW
            Bits.write(w, 96, 12, gst.wn.toLong())
            Bits.write(w, 108, 20, gst.tow.toLong())
        }

    private fun buildCedWords(iod: Int, seed: Int, wt5Gst: Gst): List<ByteArray> =
        (1..5).map { wt ->
            ByteArray(16).also { w ->
                Bits.write(w, 0, 6, wt.toLong())
                if (wt in 1..4) {
                    Bits.write(w, 6, 10, iod.toLong())
                    for (b in 2 until 16) w[b] = ((seed + wt * 13 + b) and 0xFF).toByte()
                } else {
                    // Bits 6..72 are CED health/ionosphere/BGDs; bits 73..104 carry exact WN/TOW
                    for (b in 1 until 9) w[b] = ((seed + 50 + b) and 0xFF).toByte()
                    Bits.write(w, 73, 12, wt5Gst.wn.toLong())
                    Bits.write(w, 85, 20, wt5Gst.tow.toLong())
                }
            }
        }

    private fun buildNominalPage(
        word: ByteArray,
        hkrootByte: Byte = 0,
        mackWord: ByteArray = ByteArray(4)
    ): InavPage {
        val bits = ByteArray(InavPage.SIZE_BYTES)
        Bits.set(bits, 0, 0)
        Bits.set(bits, 1, 0)
        Bits.copy(word, 0, bits, 2, 112)
        Bits.set(bits, 114, 1)
        Bits.set(bits, 115, 0)
        Bits.copy(word, 112, bits, 116, 16)
        Bits.write(bits, 132, 8, (hkrootByte.toInt() and 0xFF).toLong())
        Bits.copy(mackWord, 0, bits, 140, 32)
        val crc = Crc24q.compute(bits, 0, InavPage.CRC_OFFSET)
        Bits.write(bits, InavPage.CRC_OFFSET, 24, crc.toLong())
        val page = InavPage.fromAndroid(bits)!!
        assertTrue(page.isNominal)
        assertTrue(page.crcOk)
        return page
    }

    private fun buildSyntheticAlertDsmPkr(): Pair<ByteArray, ByteArray> {
        val pkr = ByteArray(13 * 13)
        // nb = 7 (13 blocks), mid = 0
        pkr[0] = 0x70
        // Intermediate tree nodes bytes 1..128 left as zero bytes
        // Byte 129: NPKT = 4 (ALERT_MESSAGE), NPKID = 0
        pkr[129] = 0x40
        for (i in 130 until pkr.size) pkr[i] = 0xAA.toByte()
        val leaf = pkr.copyOfRange(129, pkr.size)
        val root = MerkleTree.computeRoot(leaf, leafIndex = 0) { ByteArray(32) }
        return root to pkr
    }

    /** Manually-drained [ScheduledExecutorService] for deterministic concurrency tests */
    private class ManualScheduledExecutor : AbstractExecutorService(), ScheduledExecutorService {
        private val queue = ArrayDeque<Runnable>()
        private val periodicTasks = ArrayList<Runnable>()
        private var shutdown = false

        override fun execute(command: Runnable) {
            if (!shutdown) queue.addLast(command)
        }

        fun drain() {
            var count = 0
            while (queue.isNotEmpty()) {
                check(++count < 10_000) { "Executor drain exceeded 10,000 tasks" }
                queue.removeFirst().run()
            }
        }

        override fun schedule(command: Runnable, delay: Long, unit: TimeUnit): ScheduledFuture<*> =
            StubScheduledFuture<Any?>(command, null).also { if (delay <= 0L) execute(command) }

        override fun <V> schedule(
            callable: Callable<V>,
            delay: Long,
            unit: TimeUnit
        ): ScheduledFuture<V> {
            val task = StubScheduledFuture(callable)
            if (delay <= 0L) execute(task)
            return task
        }

        override fun scheduleAtFixedRate(
            command: Runnable,
            initialDelay: Long,
            period: Long,
            unit: TimeUnit
        ): ScheduledFuture<*> {
            periodicTasks.add(command)
            return StubScheduledFuture<Any?>(command, null)
        }

        override fun scheduleWithFixedDelay(
            command: Runnable,
            initialDelay: Long,
            delay: Long,
            unit: TimeUnit
        ): ScheduledFuture<*> {
            periodicTasks.add(command)
            return StubScheduledFuture<Any?>(command, null)
        }

        override fun shutdown() {
            shutdown = true
        }

        override fun shutdownNow(): MutableList<Runnable> {
            shutdown = true
            val remaining = ArrayList(queue)
            queue.clear()
            return remaining
        }

        override fun isShutdown(): Boolean = shutdown

        override fun isTerminated(): Boolean = shutdown && queue.isEmpty()

        override fun awaitTermination(timeout: Long, unit: TimeUnit): Boolean = isTerminated

        private class StubScheduledFuture<V> : FutureTask<V>, ScheduledFuture<V> {
            constructor(runnable: Runnable, result: V) : super(runnable, result)
            constructor(callable: Callable<V>) : super(callable)

            override fun getDelay(unit: TimeUnit): Long = 0L
            override fun compareTo(other: Delayed): Int = 0
        }
    }

    private class FakeSharedPreferences : SharedPreferences {
        private val data = LinkedHashMap<String, Any?>()
        private val listeners = LinkedHashSet<SharedPreferences.OnSharedPreferenceChangeListener>()

        override fun getAll(): MutableMap<String, *> = LinkedHashMap(data)

        override fun getString(key: String?, defValue: String?): String? =
            (data[key] as? String) ?: defValue

        @Suppress("UNCHECKED_CAST")
        override fun getStringSet(
            key: String?,
            defValues: MutableSet<String>?
        ): MutableSet<String>? {
            val stored = data[key] as? Set<String> ?: return defValues
            return LinkedHashSet(stored)
        }

        override fun getInt(key: String?, defValue: Int): Int =
            (data[key] as? Int) ?: defValue

        override fun getLong(key: String?, defValue: Long): Long =
            (data[key] as? Long) ?: defValue

        override fun getFloat(key: String?, defValue: Float): Float =
            (data[key] as? Float) ?: defValue

        override fun getBoolean(key: String?, defValue: Boolean): Boolean =
            (data[key] as? Boolean) ?: defValue

        override fun contains(key: String?): Boolean = key != null && data.containsKey(key)

        override fun edit(): SharedPreferences.Editor = EditorImpl()

        override fun registerOnSharedPreferenceChangeListener(
            listener: SharedPreferences.OnSharedPreferenceChangeListener?
        ) {
            if (listener != null) listeners.add(listener)
        }

        override fun unregisterOnSharedPreferenceChangeListener(
            listener: SharedPreferences.OnSharedPreferenceChangeListener?
        ) {
            if (listener != null) listeners.remove(listener)
        }

        private inner class EditorImpl : SharedPreferences.Editor {
            private var clearAll = false
            private val updates = LinkedHashMap<String, Any?>()
            private val removals = LinkedHashSet<String>()

            override fun putString(key: String?, value: String?): SharedPreferences.Editor = apply {
                if (key == null) return@apply
                if (value == null) {
                    removals.add(key)
                    updates.remove(key)
                } else {
                    updates[key] = value
                    removals.remove(key)
                }
            }

            override fun putStringSet(
                key: String?,
                values: MutableSet<String>?
            ): SharedPreferences.Editor = apply {
                if (key == null) return@apply
                if (values == null) {
                    removals.add(key)
                    updates.remove(key)
                } else {
                    updates[key] = LinkedHashSet(values)
                    removals.remove(key)
                }
            }

            override fun putInt(key: String?, value: Int): SharedPreferences.Editor = apply {
                if (key != null) {
                    updates[key] = value
                    removals.remove(key)
                }
            }

            override fun putLong(key: String?, value: Long): SharedPreferences.Editor = apply {
                if (key != null) {
                    updates[key] = value
                    removals.remove(key)
                }
            }

            override fun putFloat(key: String?, value: Float): SharedPreferences.Editor = apply {
                if (key != null) {
                    updates[key] = value
                    removals.remove(key)
                }
            }

            override fun putBoolean(
                key: String?,
                value: Boolean
            ): SharedPreferences.Editor = apply {
                if (key != null) {
                    updates[key] = value
                    removals.remove(key)
                }
            }

            override fun remove(key: String?): SharedPreferences.Editor = apply {
                if (key != null) {
                    removals.add(key)
                    updates.remove(key)
                }
            }

            override fun clear(): SharedPreferences.Editor = apply {
                clearAll = true
                updates.clear()
                removals.clear()
            }

            override fun commit(): Boolean {
                apply()
                return true
            }

            override fun apply() {
                val changed = LinkedHashSet<String>()
                if (clearAll) {
                    changed.addAll(data.keys)
                    data.clear()
                }
                for (k in removals) {
                    if (data.containsKey(k)) {
                        data.remove(k)
                        changed.add(k)
                    }
                }
                for ((k, v) in updates) {
                    if (data[k] != v) {
                        data[k] = v
                        changed.add(k)
                    }
                }
                for (listener in listeners.toList()) {
                    for (k in changed) {
                        listener.onSharedPreferenceChanged(this@FakeSharedPreferences, k)
                    }
                }
            }
        }
    }

    companion object {
        private val BASE_SF = Gst(1400, 30)

        /** Matches [OsnmaRepository.deviceGstSeconds] inverse (zero clock offset) */
        private fun gstToUtcMillis(gst: Gst): Long =
            (gst.totalSeconds + 2L + 1024L * 7 * 24 * 3600 + 315_964_800L - 18L) * 1_000L
    }
}
