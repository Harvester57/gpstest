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
package com.android.gpstest.library.osnma

import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Tests OSNMA M4: persisted Galileo CED navigation data blocks and non-alarming candidate
 * verification across quick restarts, corruption, live-reception gating, live-word conflict
 * eviction, security timing rules, expiry, malformed inputs, and BASELINE parity.
 */
class OsnmaStoredNavDataTest {

    private data class ReplayPage(
        val svn: Int,
        val gst: Gst,
        val page: InavPage,
        val timeCertain: Boolean = true
    )

    private data class Session1Capture(
        val exportedNavData: String,
        val storedKey: StoredTeslaKey?,
        val verifiedKroot: BuiltInKroot?
    )

    private data class SplitMetrics(
        val label: String,
        val tt1Without: Long?,
        val tt1With: Long?,
        val ttfafWithout: Long?,
        val ttfafWith: Long?,
        val authWithout: Int,
        val authWith: Int,
        val candOk: Int,
        val candRej: Int,
        val tagsFailedWith: Int,
        val wrongBlocks: Int
    )

    private data class Session2Run(
        val engine: OsnmaEngine,
        val tt1: Long?,
        val ttfaf: Long?,
        val wrongBlocks: Int,
        val sawFromStored: Boolean,
        val sawFromLive: Boolean
    )

    // ------------------------------------------------------------------------------------------
    // 1. Quick restart / warm-session speedup & truth check
    // ------------------------------------------------------------------------------------------

    @Test
    fun warmRestart_gscAndPixelLogs_speedsUpWithoutErrorsOrWrongBlocks() {
        val gscPages = loadGscPages()
        val gscRoot = Bits.fromHex(TestVectors.MERKLE_ROOT_1)
        val gscPubKeys = listOf(TestVectors.publicKey1())
        val gscKroots = listOf(captureGscBuiltInKroot())

        val pixel10Pages = loadLogPages("/osnma/pixel10proxl_gal_inav.txt")
        val pixel11Pages = loadLogPages("/osnma/pixel11pro_gal_inav.txt")
        val galRoot = Bits.fromHex(GalileoKeys.MERKLE_ROOT)
        val galPubKeys = GalileoKeys.builtInKeys(galRoot)
        val galKroots = GalileoKeys.builtInKroots()

        val rows = listOf(
            runWarmRestartSplit(
                label = "GSC 8m (s1=2m, gap=0s)",
                pages = gscPages,
                merkleRoot = gscRoot,
                publicKeys = gscPubKeys,
                builtInKroots = gscKroots,
                session1Seconds = 120L,
                gapSeconds = 0L
            ),
            runWarmRestartSplit(
                label = "GSC 8m (s1=1m, gap=5m)",
                pages = gscPages,
                merkleRoot = gscRoot,
                publicKeys = gscPubKeys,
                builtInKroots = gscKroots,
                session1Seconds = 60L,
                gapSeconds = 300L
            ),
            runWarmRestartSplit(
                label = "Pixel 10 Pro XL (s1=10m, gap=0s)",
                pages = pixel10Pages,
                merkleRoot = galRoot,
                publicKeys = galPubKeys,
                builtInKroots = galKroots,
                session1Seconds = 600L,
                gapSeconds = 0L
            ),
            runWarmRestartSplit(
                label = "Pixel 10 Pro XL (s1=7m, gap=5m)",
                pages = pixel10Pages,
                merkleRoot = galRoot,
                publicKeys = galPubKeys,
                builtInKroots = galKroots,
                session1Seconds = 420L,
                gapSeconds = 300L
            ),
            runWarmRestartSplit(
                label = "Pixel 10 Pro XL (s1=29m, gap=5m)",
                pages = pixel10Pages,
                merkleRoot = galRoot,
                publicKeys = galPubKeys,
                builtInKroots = galKroots,
                session1Seconds = 1740L,
                gapSeconds = 300L
            ),
            runWarmRestartSplit(
                label = "Pixel 11 Pro (s1=10m, gap=0s)",
                pages = pixel11Pages,
                merkleRoot = galRoot,
                publicKeys = galPubKeys,
                builtInKroots = galKroots,
                session1Seconds = 600L,
                gapSeconds = 0L
            ),
            runWarmRestartSplit(
                label = "Pixel 11 Pro (s1=6m, gap=5m)",
                pages = pixel11Pages,
                merkleRoot = galRoot,
                publicKeys = galPubKeys,
                builtInKroots = galKroots,
                session1Seconds = 360L,
                gapSeconds = 300L
            )
        )

        printMetricsTable(rows)

        var strictSpeedupSplits = 0
        for (m in rows) {
            assertEquals("${m.label}: tagsFailed must be 0", 0, m.tagsFailedWith)
            assertEquals("${m.label}: wrong authenticated blocks must be 0", 0, m.wrongBlocks)
            assertTrue("${m.label}: expected storedNavCandidatesOk > 0", m.candOk > 0)
            assertNotNull("${m.label}: expected tt1With", m.tt1With)
            if (m.tt1Without != null) {
                assertTrue(
                    "${m.label}: tt1With (${m.tt1With}) slower than tt1Without (${m.tt1Without})",
                    m.tt1With!! <= m.tt1Without
                )
            }
            if (m.ttfafWithout != null) {
                assertNotNull("${m.label}: expected ttfafWith", m.ttfafWith)
                assertTrue(
                    "${m.label}: ttfafWith (${m.ttfafWith}) slower than " +
                        "ttfafWithout (${m.ttfafWithout})",
                    m.ttfafWith!! <= m.ttfafWithout
                )
            }
            val tt1Improved = m.tt1With != null &&
                (m.tt1Without == null || m.tt1With < m.tt1Without)
            val ttfafImproved = m.ttfafWith != null &&
                (m.ttfafWithout == null || m.ttfafWith < m.ttfafWithout)
            if (tt1Improved || ttfafImproved) strictSpeedupSplits++
            assertTrue(
                "${m.label}: expected strictly lower tt1 or ttfaf " +
                    "(tt1: ${m.tt1Without}->${m.tt1With}, " +
                    "ttfaf: ${m.ttfafWithout}->${m.ttfafWith})",
                tt1Improved || ttfafImproved
            )
        }
        assertEquals(rows.size, strictSpeedupSplits)
    }

    private fun runWarmRestartSplit(
        label: String,
        pages: List<ReplayPage>,
        merkleRoot: ByteArray,
        publicKeys: List<OsnmaPublicKey>,
        builtInKroots: List<BuiltInKroot>,
        session1Seconds: Long,
        gapSeconds: Long
    ): SplitMetrics {
        val startGst = pages.first().gst
        val s1EndTotal = startGst.totalSeconds + session1Seconds
        val s2StartTotal = s1EndTotal + gapSeconds

        val s1Pages = pages.filter { it.gst.totalSeconds < s1EndTotal }
        val s2Pages = pages.filter { it.gst.totalSeconds >= s2StartTotal }
        assertTrue("$label: session 1 pages empty", s1Pages.isNotEmpty())
        assertTrue("$label: session 2 pages empty", s2Pages.isNotEmpty())

        // Build ground-truth broadcast CED history across the entire recording
        val broadcastTruth = collectBroadcastCeds(pages)

        // Session 1: capture exported nav data and warm-start TESLA key / KROOT
        val capture = runSession1(s1Pages, merkleRoot, publicKeys, builtInKroots)
        assertTrue("$label: session 1 exported navData empty", capture.exportedNavData.isNotEmpty())
        val krootsForS2 = listOfNotNull(capture.verifiedKroot) + builtInKroots

        val without = runSession2(
            pages = s2Pages,
            merkleRoot = merkleRoot,
            publicKeys = publicKeys,
            storedKey = capture.storedKey,
            builtInKroots = krootsForS2,
            storedNavData = null,
            broadcastTruth = broadcastTruth
        )
        val withStored = runSession2(
            pages = s2Pages,
            merkleRoot = merkleRoot,
            publicKeys = publicKeys,
            storedKey = capture.storedKey,
            builtInKroots = krootsForS2,
            storedNavData = capture.exportedNavData,
            broadcastTruth = broadcastTruth
        )

        val opt = withStored.engine.optimizationStatistics
        // Verify origin tracking: cold restart is live-only; warm restart observes stored origin
        assertTrue("$label: cold restart should observe live origin", without.sawFromLive)
        assertFalse("$label: cold restart must never observe stored origin", without.sawFromStored)
        assertTrue("$label: warm restart should observe stored origin", withStored.sawFromStored)
        assertTrue("$label: warm restart should observe live origin", withStored.sawFromLive)
        return SplitMetrics(
            label = label,
            tt1Without = without.tt1,
            tt1With = withStored.tt1,
            ttfafWithout = without.ttfaf,
            ttfafWith = withStored.ttfaf,
            authWithout = without.engine.status().authenticatedSatellites.size,
            authWith = withStored.engine.status().authenticatedSatellites.size,
            candOk = opt.storedNavCandidatesOk,
            candRej = opt.storedNavCandidatesRejected,
            tagsFailedWith = withStored.engine.statistics.tagsFailed,
            wrongBlocks = withStored.wrongBlocks
        )
    }

    private fun runSession1(
        pages: List<ReplayPage>,
        merkleRoot: ByteArray,
        publicKeys: List<OsnmaPublicKey>,
        builtInKroots: List<BuiltInKroot>
    ): Session1Capture {
        var latestKey: StoredTeslaKey? = null
        var capturedKroot: BuiltInKroot? = null
        val engine = OsnmaEngine(
            merkleRoot = merkleRoot,
            initialKeys = publicKeys,
            listener = object : OsnmaEngine.Listener {
                override fun onTeslaKeyVerified(key: StoredTeslaKey) {
                    latestKey = key
                }

                override fun onKrootVerified(kroot: BuiltInKroot) {
                    capturedKroot = kroot
                }
            },
            builtInKroots = builtInKroots
        )
        for (p in pages) {
            engine.feedPage(p.svn, p.gst, p.page, timeCertain = p.timeCertain)
        }
        engine.flushSubframe()
        return Session1Capture(engine.exportNavData(), latestKey, capturedKroot)
    }

    private fun runSession2(
        pages: List<ReplayPage>,
        merkleRoot: ByteArray,
        publicKeys: List<OsnmaPublicKey>,
        storedKey: StoredTeslaKey?,
        builtInKroots: List<BuiltInKroot>,
        storedNavData: String?,
        broadcastTruth: Map<Int, List<Pair<Gst, ByteArray>>>
    ): Session2Run {
        val engine = OsnmaEngine(
            merkleRoot = merkleRoot,
            initialKeys = publicKeys,
            storedKey = storedKey,
            builtInKroots = builtInKroots,
            storedNavData = storedNavData
        )
        val startTotal = pages.first().gst.totalSeconds
        var tt1: Long? = null
        var ttfaf: Long? = null
        var wrongBlocks = 0
        var sawFromStored = false
        var sawFromLive = false
        val checkedAuth = HashSet<Pair<Int, Gst>>()

        fun inspectAt(currentTotal: Long) {
            val status = engine.status()
            val authSats = status.authenticatedSatellites
            if (tt1 == null && authSats.isNotEmpty()) {
                tt1 = currentTotal - startTotal
            }
            if (ttfaf == null && authSats.size >= 4) {
                ttfaf = currentTotal - startTotal
            }
            for (sat in authSats) {
                if (engine.hasStoredCedAuth(sat.svn)) sawFromStored = true
                if (engine.hasLiveCedAuth(sat.svn)) sawFromLive = true
            }
            val unverifiedSats = authSats.filter { sat ->
                val gst = sat.cedAuthGst ?: return@filter false
                (sat.svn to gst) !in checkedAuth
            }
            if (unverifiedSats.isNotEmpty()) {
                for (sat in unverifiedSats) {
                    val authGst = sat.cedAuthGst ?: continue
                    checkedAuth.add(sat.svn to authGst)
                    val authBits = engine.authenticatedCedBits(sat.svn)
                    val authNavSf = authGst.subframe().addSubframes(-1)
                    val ok = authBits != null &&
                        matchesBroadcastTruth(sat.svn, authNavSf, authBits, broadcastTruth)
                    if (!ok) wrongBlocks++
                }
            }
        }

        var prevTagsOk = 0
        val seenSats = HashSet<Int>()
        for (p in pages) {
            val newSat = seenSats.add(p.svn)
            engine.feedPage(p.svn, p.gst, p.page, timeCertain = p.timeCertain)
            val tagsOkNow = engine.statistics.tagsOk
            if (tagsOkNow != prevTagsOk || newSat || tt1 == null || ttfaf == null) {
                prevTagsOk = tagsOkNow
                inspectAt(p.gst.totalSeconds)
            }
        }
        engine.flushSubframe()
        inspectAt(pages.last().gst.totalSeconds)
        return Session2Run(engine, tt1, ttfaf, wrongBlocks, sawFromStored, sawFromLive)
    }

    /**
     * Independent raw-word CED assembler reading [InavPage.word] directly using the Galileo OS SIS
     * ICD bit ranges (WT1[6..126) || WT2[6..126) || WT3[6..128) || WT4[6..126) || WT5[6..73)) and
     * verifying identical 10-bit IODnav across WT 1..4 without calling [NavDataStore].
     */
    private fun collectBroadcastCeds(
        pages: List<ReplayPage>
    ): Map<Int, List<Pair<Gst, ByteArray>>> {
        val rawWords = HashMap<Int, HashMap<Int, Pair<Gst, ByteArray>>>()
        val history = HashMap<Int, ArrayList<Pair<Gst, ByteArray>>>()

        fun assembleIfComplete(svn: Int) {
            val byType = rawWords[svn] ?: return
            val w1 = byType[1] ?: return
            val w2 = byType[2] ?: return
            val w3 = byType[3] ?: return
            val w4 = byType[4] ?: return
            val w5 = byType[5] ?: return
            val iod1 = readRawBits(w1.second, 6, 10)
            if (readRawBits(w2.second, 6, 10) != iod1 ||
                readRawBits(w3.second, 6, 10) != iod1 ||
                readRawBits(w4.second, 6, 10) != iod1
            ) {
                return
            }
            val out = ByteArray(69)
            copyRawBits(w1.second, 6, out, 0, 120)
            copyRawBits(w2.second, 6, out, 120, 120)
            copyRawBits(w3.second, 6, out, 240, 122)
            copyRawBits(w4.second, 6, out, 362, 120)
            copyRawBits(w5.second, 6, out, 482, 67)
            val lastSf = maxOf(w1.first, w2.first, w3.first, w4.first, w5.first)
            val list = history.getOrPut(svn) { ArrayList() }
            val last = list.lastOrNull()
            when {
                last == null -> list.add(lastSf to out)
                last.first == lastSf -> list[list.lastIndex] = lastSf to out
                !last.second.contentEquals(out) -> list.add(lastSf to out)
            }
        }

        for (p in pages) {
            if (!p.page.isNominal || !p.page.crcOk || p.page.wordType == 63) continue
            val word = p.page.word
            val wt = readRawBits(word, 0, 6)
            if (wt !in 1..5) continue
            rawWords.getOrPut(p.svn) { HashMap() }[wt] = p.gst.subframe() to word
            assembleIfComplete(p.svn)
        }
        return history
    }

    private fun readRawBits(data: ByteArray, offset: Int, length: Int): Int {
        var value = 0
        for (i in 0 until length) {
            val idx = offset + i
            val bit = (data[idx ushr 3].toInt() ushr (7 - (idx and 7))) and 1
            value = (value shl 1) or bit
        }
        return value
    }

    private fun copyRawBits(
        src: ByteArray,
        srcOffset: Int,
        dst: ByteArray,
        dstOffset: Int,
        length: Int
    ) {
        for (i in 0 until length) {
            val s = srcOffset + i
            val bit = (src[s ushr 3].toInt() ushr (7 - (s and 7))) and 1
            val d = dstOffset + i
            val mask = 1 shl (7 - (d and 7))
            val cur = dst[d ushr 3].toInt()
            dst[d ushr 3] = (if (bit != 0) cur or mask else cur and mask.inv()).toByte()
        }
    }

    private fun matchesBroadcastTruth(
        svn: Int,
        authNavSf: Gst,
        cedBits: ByteArray,
        truth: Map<Int, List<Pair<Gst, ByteArray>>>
    ): Boolean {
        val latest = truth[svn]?.lastOrNull { (sf, _) -> sf <= authNavSf } ?: return false
        return latest.second.contentEquals(cedBits)
    }

    private fun printMetricsTable(rows: List<SplitMetrics>) {
        fun fmt(v: Long?): String = v?.let { "${it}s" } ?: "-"
        val border =
            "+----------------------------------+-----------+-----------+" +
                "------------+------------+---------+----------+--------+--------+"
        val header =
            "| Scenario                         | TT1 (no)  | TT1 (yes) |" +
                " TTFAF (no) | TTFAF (yes)| Auth    | Cand OK  | Rej    | Fail   |"
        println("")
        println(border)
        println(header)
        println(border)
        for (r in rows) {
            println(
                String.format(
                    "| %-32s | %9s | %9s | %10s | %10s | %3d/%-3d | %8d | %6d | %6d |",
                    r.label,
                    fmt(r.tt1Without),
                    fmt(r.tt1With),
                    fmt(r.ttfafWithout),
                    fmt(r.ttfafWith),
                    r.authWithout,
                    r.authWith,
                    r.candOk,
                    r.candRej,
                    r.tagsFailedWith
                )
            )
        }
        println(border)
        println("")
    }

    // ------------------------------------------------------------------------------------------
    // 2. Corrupted / 1-bit-flipped stored nav data
    // ------------------------------------------------------------------------------------------

    @Test
    fun corruptedStoredNavData_evictedSilentlyOncePerSatAndMatchesColdRun() {
        val pages = loadGscPages()
        val gscRoot = Bits.fromHex(TestVectors.MERKLE_ROOT_1)
        val gscPubKeys = listOf(TestVectors.publicKey1())
        val gscKroots = listOf(captureGscBuiltInKroot())

        val splitTotal = pages.first().gst.totalSeconds + 120L
        val s1Pages = pages.filter { it.gst.totalSeconds < splitTotal }
        val s2Pages = pages.filter { it.gst.totalSeconds >= splitTotal }

        val capture = runSession1(s1Pages, gscRoot, gscPubKeys, gscKroots)
        val parsedValid = parseExportedNavData(capture.exportedNavData)
        assertTrue(parsedValid.size >= 15)

        // Flip 1 non-IOD bit in WT 3 (CED payload bit 300; WT 3 is bits 240..361, IOD is 240..249)
        // in every satellite's stored CED block while preserving IODs and trailing 3 zero bits.
        val corrupted = flipCedBit(capture.exportedNavData, 300)
        val checkStore = NavDataStore()
        checkStore.importStoredNavData(corrupted)
        for (svn in parsedValid.keys) {
            assertNotNull("Expected corrupted candidate for E%02d to import".format(svn),
                checkStore.storedCandidate(svn))
        }

        // 2a) Session 2 with all satellites corrupted: withhold live WT 3 during the first 2
        // subframes so live-word conflict does not pre-evict before MAC verification runs,
        // exercising actual non-alarming MAC rejection & immediate eviction per satellite.
        val s2FirstSf = s2Pages.first().gst.subframe()
        val twoSfEnd = s2FirstSf.addSubframes(2).totalSeconds
        val eventsWithCorrupt = ArrayList<OsnmaEvent>()
        val corruptEngine = OsnmaEngine(
            merkleRoot = gscRoot,
            initialKeys = gscPubKeys,
            listener = object : OsnmaEngine.Listener {
                override fun onEvent(event: OsnmaEvent) {
                    eventsWithCorrupt.add(event)
                }
            },
            storedKey = capture.storedKey,
            builtInKroots = gscKroots,
            storedNavData = corrupted
        )
        val plainEngine = OsnmaEngine(
            merkleRoot = gscRoot,
            initialKeys = gscPubKeys,
            storedKey = capture.storedKey,
            builtInKroots = gscKroots,
            storedNavData = null
        )
        var checkedMidExport = false
        for (p in s2Pages) {
            val page = if (p.gst.totalSeconds < twoSfEnd && p.page.wordType == 3) {
                replaceWordWithWt16(p.page)
            } else {
                p.page
            }
            if (!checkedMidExport && p.gst.totalSeconds >= twoSfEnd) {
                checkedMidExport = true
                // Rejected stored candidates must not be re-exported before live blocks complete
                assertEquals(0, corruptEngine.optimizationStatistics.storedNavCandidatesOk)
                assertTrue(corruptEngine.optimizationStatistics.storedNavCandidatesRejected > 0)
                val midExport = parseExportedNavData(corruptEngine.exportNavData())
                assertTrue(
                    "Expected rejected stored candidates not to be re-exported",
                    midExport.size < parsedValid.size
                )
            }
            corruptEngine.feedPage(p.svn, p.gst, page)
            plainEngine.feedPage(p.svn, p.gst, page)
        }
        corruptEngine.flushSubframe()
        plainEngine.flushSubframe()

        val opt = corruptEngine.optimizationStatistics
        assertEquals(0, opt.storedNavCandidatesOk)
        assertTrue(
            "Expected storedNavCandidatesRejected > 0",
            opt.storedNavCandidatesRejected > 0
        )
        assertTrue(
            "Expected at most 1 rejection per satellite (${opt.storedNavCandidatesRejected} <= " +
                "${parsedValid.size})",
            opt.storedNavCandidatesRejected <= parsedValid.size
        )
        assertEquals(0, corruptEngine.statistics.tagsFailed)
        val unexpectedEvents = eventsWithCorrupt.filter {
            it.type == OsnmaEvent.Type.ERROR || it.type == OsnmaEvent.Type.WARNING
        }
        assertTrue("Zero ERROR/WARNING events expected, got $unexpectedEvents",
            unexpectedEvents.isEmpty())
        val corruptStatus = corruptEngine.status()
        val plainStatus = plainEngine.status()
        for (sat in corruptStatus.satellites) {
            assertEquals("E%02d tagsFailed".format(sat.svn), 0, sat.tagsFailed)
            assertNull("E%02d lastFailureGst".format(sat.svn), sat.lastFailureGst)
        }
        assertEquals(
            plainStatus.authenticatedSatellites.map { it.svn },
            corruptStatus.authenticatedSatellites.map { it.svn }
        )
        for (sat in plainStatus.authenticatedSatellites) {
            assertTrue(plainEngine.hasLiveCedAuth(sat.svn))
            assertFalse(plainEngine.hasStoredCedAuth(sat.svn))
            assertTrue(corruptEngine.hasLiveCedAuth(sat.svn))
            assertFalse(corruptEngine.hasStoredCedAuth(sat.svn))
        }
        assertEquals(plainEngine.statistics.tagsOk, corruptEngine.statistics.tagsOk)
        assertEquals(plainEngine.statistics.tagsOkAdkd0, corruptEngine.statistics.tagsOkAdkd0)
        assertEquals(plainEngine.statistics.tagsOkAdkd4, corruptEngine.statistics.tagsOkAdkd4)
        assertEquals(plainEngine.statistics.tagsOkAdkd12, corruptEngine.statistics.tagsOkAdkd12)

        // 2b) Single corrupted satellite with live WT 3 masked across all subframes of session 2:
        // proves exact once-per-satellite eviction (never retried) and exclusion from exportNavData
        val targetSvn = findCrossAuthTargetInFirstSubframe(
            s2Pages, gscRoot, gscPubKeys, capture.storedKey, gscKroots, capture.exportedNavData
        )
        val singleCorrupt = singleEntryExport(corrupted, targetSvn)
        val singleEvents = ArrayList<OsnmaEvent>()
        val singleEngine = OsnmaEngine(
            merkleRoot = gscRoot,
            initialKeys = gscPubKeys,
            listener = object : OsnmaEngine.Listener {
                override fun onEvent(event: OsnmaEvent) {
                    singleEvents.add(event)
                }
            },
            storedKey = capture.storedKey,
            builtInKroots = gscKroots,
            storedNavData = singleCorrupt
        )
        for (p in s2Pages) {
            // Mask WT 3 to WT 16 for targetSvn so live-word conflict does not pre-evict and live
            // CED never completes, while keeping all OSNMA pages intact.
            val page = if (p.svn == targetSvn && p.page.wordType == 3) {
                replaceWordWithWt16(p.page)
            } else {
                p.page
            }
            singleEngine.feedPage(p.svn, p.gst, page)
        }
        singleEngine.flushSubframe()

        assertEquals(0, singleEngine.optimizationStatistics.storedNavCandidatesOk)
        assertEquals(1, singleEngine.optimizationStatistics.storedNavCandidatesRejected)
        assertEquals(0, singleEngine.statistics.tagsFailed)
        assertTrue(
            singleEvents.none {
                it.type == OsnmaEvent.Type.ERROR || it.type == OsnmaEvent.Type.WARNING
            }
        )
        assertFalse(
            "Rejected stored candidate must not be re-exported",
            targetSvn in parseExportedNavData(singleEngine.exportNavData())
        )

        // 2c) Corrupted stored candidate failing on an out-of-view satellite (0 live pages fed)
        // must NOT create a phantom SatTracking entry or emit ERROR/WARNING events.
        val outOfViewEvents = ArrayList<OsnmaEvent>()
        val outOfViewEngine = OsnmaEngine(
            merkleRoot = gscRoot,
            initialKeys = gscPubKeys,
            listener = object : OsnmaEngine.Listener {
                override fun onEvent(event: OsnmaEvent) {
                    outOfViewEvents.add(event)
                }
            },
            storedKey = capture.storedKey,
            builtInKroots = gscKroots,
            storedNavData = singleCorrupt
        )
        for (p in s2Pages) {
            if (p.gst.totalSeconds >= twoSfEnd) break
            if (p.svn == targetSvn) continue
            outOfViewEngine.feedPage(p.svn, p.gst, p.page)
        }
        assertEquals(0, outOfViewEngine.optimizationStatistics.storedNavCandidatesOk)
        assertEquals(1, outOfViewEngine.optimizationStatistics.storedNavCandidatesRejected)
        assertEquals(0, outOfViewEngine.statistics.tagsFailed)
        assertTrue(
            "Out-of-view mismatch must not create a phantom SatTracking entry",
            outOfViewEngine.status().satellites.none { it.svn == targetSvn }
        )
        assertTrue(
            outOfViewEvents.none {
                it.type == OsnmaEvent.Type.ERROR || it.type == OsnmaEvent.Type.WARNING
            }
        )
        assertFalse(targetSvn in parseExportedNavData(outOfViewEngine.exportNavData()))

        // 2d) When uncorrupted live WT 3 arrives in subframe 0, live-word conflict silently
        // evicts the corrupted candidates even before MAC verification with 0 errors and parity.
        val liveConflictEngine = OsnmaEngine(
            merkleRoot = gscRoot,
            initialKeys = gscPubKeys,
            storedKey = capture.storedKey,
            builtInKroots = gscKroots,
            storedNavData = corrupted
        )
        val fullPlainEngine = OsnmaEngine(
            merkleRoot = gscRoot,
            initialKeys = gscPubKeys,
            storedKey = capture.storedKey,
            builtInKroots = gscKroots,
            storedNavData = null
        )
        for (p in s2Pages) {
            liveConflictEngine.feedPage(p.svn, p.gst, p.page)
            fullPlainEngine.feedPage(p.svn, p.gst, p.page)
        }
        liveConflictEngine.flushSubframe()
        fullPlainEngine.flushSubframe()
        assertEquals(0, liveConflictEngine.optimizationStatistics.storedNavCandidatesOk)
        assertEquals(0, liveConflictEngine.statistics.tagsFailed)
        assertEquals(
            fullPlainEngine.status().authenticatedSatellites.map { it.svn },
            liveConflictEngine.status().authenticatedSatellites.map { it.svn }
        )
    }

    // ------------------------------------------------------------------------------------------
    // 3. Live-reception guard (out-of-view satellite)
    // ------------------------------------------------------------------------------------------

    @Test
    fun liveReceptionGuard_blocksOutOfViewSatelliteUntilFirstLivePage() {
        val pages = loadGscPages()
        val gscRoot = Bits.fromHex(TestVectors.MERKLE_ROOT_1)
        val gscPubKeys = listOf(TestVectors.publicKey1())
        val gscKroots = listOf(captureGscBuiltInKroot())

        val splitTotal = pages.first().gst.totalSeconds + 120L
        val s1Pages = pages.filter { it.gst.totalSeconds < splitTotal }
        val s2Pages = pages.filter { it.gst.totalSeconds >= splitTotal }
        val capture = runSession1(s1Pages, gscRoot, gscPubKeys, gscKroots)

        val targetSvn = findCrossAuthTargetInFirstSubframe(
            s2Pages, gscRoot, gscPubKeys, capture.storedKey, gscKroots, capture.exportedNavData
        )
        val s2FirstSf = s2Pages.first().gst.subframe()
        val twoSubframesEnd = s2FirstSf.addSubframes(2).totalSeconds

        // 3a) Full storedNavData, withholding all pages of targetSvn for first 2 subframes
        val engineAll = OsnmaEngine(
            merkleRoot = gscRoot,
            initialKeys = gscPubKeys,
            storedKey = capture.storedKey,
            builtInKroots = gscKroots,
            storedNavData = capture.exportedNavData
        )
        for (p in s2Pages) {
            if (p.gst.totalSeconds >= twoSubframesEnd) break
            if (p.svn == targetSvn) continue
            engineAll.feedPage(p.svn, p.gst, p.page)
        }
        val statusBeforeAll = engineAll.status()
        val targetBeforeAll = statusBeforeAll.satellites.first { it.svn == targetSvn }
        assertNull(targetBeforeAll.lastPageGst)
        assertTrue(
            "Expected cross-auth cedAuthBits >= 40, got ${targetBeforeAll.cedAuthBits}",
            targetBeforeAll.cedAuthBits >= SatelliteAuthStatus.MIN_AUTH_BITS
        )
        assertFalse(targetBeforeAll.cedCurrent)
        assertFalse(targetBeforeAll.cedAuthenticated)
        assertFalse(targetSvn in statusBeforeAll.authenticatedSatellites.map { it.svn })
        assertFalse(targetSvn in statusBeforeAll.marks())

        // 3b) Only targetSvn has stored data while no live satellite is authenticated yet ->
        //     phase must stay WAITING_FOR_TAGS, then flip immediately on 1 live page of targetSvn
        val engineOnly = OsnmaEngine(
            merkleRoot = gscRoot,
            initialKeys = gscPubKeys,
            storedKey = capture.storedKey,
            builtInKroots = gscKroots,
            storedNavData = singleEntryExport(capture.exportedNavData, targetSvn)
        )
        for (p in s2Pages) {
            if (p.gst.totalSeconds >= twoSubframesEnd) break
            if (p.svn == targetSvn) continue
            engineOnly.feedPage(p.svn, p.gst, p.page)
        }
        val statusWaiting = engineOnly.status()
        val targetWaiting = statusWaiting.satellites.first { it.svn == targetSvn }
        assertNull(targetWaiting.lastPageGst)
        assertTrue(targetWaiting.cedAuthBits >= SatelliteAuthStatus.MIN_AUTH_BITS)
        assertFalse(targetWaiting.cedCurrent)
        assertFalse(targetWaiting.cedAuthenticated)
        assertTrue(statusWaiting.authenticatedSatellites.isEmpty())
        assertFalse(targetSvn in statusWaiting.marks())
        assertEquals(OsnmaStatus.Phase.WAITING_FOR_TAGS, statusWaiting.phase)

        // Feed ONE live non-CED page of targetSvn (without completing WT 1..5)
        val liveNonCed = s2Pages.first {
            it.svn == targetSvn &&
                it.gst.totalSeconds >= twoSubframesEnd &&
                it.page.wordType !in 1..5 &&
                it.page.wordType != 63
        }
        assertTrue(engineOnly.feedPage(targetSvn, liveNonCed.gst, liveNonCed.page))
        val statusAfterOnePage = engineOnly.status()
        val targetAfterOnePage = statusAfterOnePage.satellites.first { it.svn == targetSvn }
        assertEquals(liveNonCed.gst, targetAfterOnePage.lastPageGst)
        assertTrue(targetAfterOnePage.cedCurrent)
        assertTrue(targetAfterOnePage.cedAuthenticated)
        assertTrue(engineOnly.hasStoredCedAuth(targetSvn))
        assertFalse(engineOnly.hasLiveCedAuth(targetSvn))
        assertTrue(targetSvn in statusAfterOnePage.authenticatedSatellites.map { it.svn })
        assertEquals(OsnmaMark.AUTHENTICATED, statusAfterOnePage.marks()[targetSvn])
        assertEquals(OsnmaStatus.Phase.AUTHENTICATING, statusAfterOnePage.phase)

        // 3c) Feeding ONE matching live WT 2 page (still without completing WT 1..5) also
        //     immediately flips cedCurrent and cedAuthenticated to true
        val engineWt2 = OsnmaEngine(
            merkleRoot = gscRoot,
            initialKeys = gscPubKeys,
            storedKey = capture.storedKey,
            builtInKroots = gscKroots,
            storedNavData = singleEntryExport(capture.exportedNavData, targetSvn)
        )
        for (p in s2Pages) {
            if (p.gst.totalSeconds >= twoSubframesEnd) break
            if (p.svn == targetSvn) continue
            engineWt2.feedPage(p.svn, p.gst, p.page)
        }
        assertEquals(OsnmaStatus.Phase.WAITING_FOR_TAGS, engineWt2.status().phase)
        val storedCed = parseExportedNavData(capture.exportedNavData)[targetSvn]!!
        val matchingWt2 = reconstructCedWords(storedCed.bits)[1]
        assertTrue(engineWt2.feedPage(targetSvn, liveNonCed.gst, buildNominalPage(matchingWt2)))
        val statusAfterWt2 = engineWt2.status()
        val targetAfterWt2 = statusAfterWt2.satellites.first { it.svn == targetSvn }
        assertTrue(targetAfterWt2.cedCurrent)
        assertTrue(targetAfterWt2.cedAuthenticated)
        assertTrue(engineWt2.hasStoredCedAuth(targetSvn))
        assertFalse(engineWt2.hasLiveCedAuth(targetSvn))
        assertEquals(OsnmaStatus.Phase.AUTHENTICATING, statusAfterWt2.phase)
    }

    /**
     * If an out-of-view satellite is authenticated from stored data on subframe 1, then evicted by
     * a tag mismatch on subframe 2 (e.g., ephemeris changed while out of view), a subsequent live
     * page must NOT resurrect the evicted stored block.
     */
    @Test
    fun outOfViewStoredAuth_evictedOnLaterSubframe_doesNotResurrectOnLivePage() {
        val sf0 = Gst(1400, 0)
        val sf1 = Gst(1400, 30)
        val sf2 = Gst(1400, 60)
        val sf3 = Gst(1400, 90)
        val nmaHeaderOp = ((NmaStatus.OPERATIONAL.ordinal shl 6) or (1 shl 4) or
            (Cpks.NOMINAL.ordinal shl 1)).toByte()
        val chain = TeslaChain(
            chainId = 1,
            hashFunction = HashFunction.SHA_256,
            macFunction = MacFunction.HMAC_SHA_256,
            keySizeBytes = 16,
            tagSizeBits = 40,
            macLookupTable = 34,
            alpha = 0x334455667788L
        )
        val k3 = TeslaKey(Bits.fromHex("112233445566778899AABBCCDDEEFF00"), chain, sf3)
        val k2 = k3.previous()
        val k0 = k2.derive(2)

        val prna = 5
        val prnd = 6
        val oldStore = NavDataStore()
        buildCedWords(iod = 20, seed = 0x10).forEach { oldStore.feed(prnd, sf0, it) }
        val exportedOld = oldStore.exportNavData(sf0)
        val oldCedBits = oldStore.cedAndStatus(prnd, sf0)!!.bits

        val newStore = NavDataStore()
        buildCedWords(iod = 21, seed = 0x50).forEach { newStore.feed(prnd, sf1, it) }
        val newCedBits = newStore.cedAndStatus(prnd, sf1)!!.bits

        // sf1 (msg = 1): valid cross-auth tag at fixed slot 2 (F00E) over oldCedBits using k2
        val mackSf1 = ByteArray(SubframeLayout.MACK_BYTES)
        populateValidMaclt34TagInfos(mackSf1, chain, prna, sf1, unusedCrossSvn = 30)
        writeTag(
            mackSf1, 2, chain.tagSizeBits + 16, chain.tagSizeBits,
            prnd, prna, 0, 2, sf1, k2, oldCedBits
        )
        writeMacseq(mackSf1, chain, prna, sf1, k2)

        // sf2 (msg = 0): carries k2 AND a cross-auth tag at fixed slot 5 (F00E) over newCedBits
        // using k3 (will mismatch stored oldCedBits once k3 arrives in sf3)
        val mackSf2 = ByteArray(SubframeLayout.MACK_BYTES)
        populateValidMaclt34TagInfos(mackSf2, chain, prna, sf2, unusedCrossSvn = 30)
        writeTag(
            mackSf2, 5, chain.tagSizeBits + 16, chain.tagSizeBits,
            prnd, prna, 0, 2, sf2, k3, newCedBits
        )
        writeMacseq(mackSf2, chain, prna, sf2, k3)
        Bits.copy(k2.data, 0, mackSf2, chain.keyOffsetBits, chain.keySizeBits)

        // sf3: carries k3
        val mackSf3 = ByteArray(SubframeLayout.MACK_BYTES).also {
            Bits.copy(k3.data, 0, it, chain.keyOffsetBits, chain.keySizeBits)
        }

        val engine = OsnmaEngine(
            merkleRoot = null,
            storedKey = k0.toStored(),
            storedNavData = exportedOld
        )
        feedSubframeMack(engine, prna, sf1, nmaHeaderOp, mackSf1)
        feedSubframeMack(engine, prna, sf2, nmaHeaderOp, mackSf2)

        // After sf2: prnd has 40 stored-auth bits while out of view
        val satMid = engine.status().satellites.first { it.svn == prnd }
        assertNull(satMid.lastPageGst)
        assertEquals(40, satMid.cedAuthBits)
        assertFalse(satMid.cedCurrent)
        assertFalse(satMid.cedAuthenticated)
        assertTrue(engine.hasStoredCedAuth(prnd))
        assertFalse(engine.hasLiveCedAuth(prnd))
        assertEquals(1, engine.optimizationStatistics.storedNavCandidatesOk)

        // Deliver sf3 carrying k3: sf2 tag mismatches stored oldCedBits -> evicted silently
        feedSubframeMack(engine, prna, sf3, nmaHeaderOp, mackSf3)
        assertEquals(1, engine.optimizationStatistics.storedNavCandidatesRejected)
        assertEquals(0, engine.statistics.tagsFailed)
        assertEquals("", engine.exportNavData())

        // Now a live non-CED page of prnd arrives: must NOT resurrect the evicted stored block
        val wt16 = ByteArray(16).also { Bits.write(it, 0, 6, 16L) }
        assertTrue(engine.feedPage(prnd, sf3.addSeconds(29), buildNominalPage(wt16)))
        val satAfterLive = engine.status().satellites.first { it.svn == prnd }
        assertEquals(sf3.addSeconds(29), satAfterLive.lastPageGst)
        assertEquals(40, satAfterLive.cedAuthBits)
        assertFalse(satAfterLive.cedCurrent)
        assertFalse(satAfterLive.cedAuthenticated)
        assertTrue(engine.status().authenticatedSatellites.isEmpty())
    }

    // ------------------------------------------------------------------------------------------
    // 4. Live-word conflict eviction & complete live takeover
    // ------------------------------------------------------------------------------------------

    @Test
    fun liveWordConflictEviction_andCompleteLiveTakeover() {
        val pages = loadGscPages()
        val gscRoot = Bits.fromHex(TestVectors.MERKLE_ROOT_1)
        val gscPubKeys = listOf(TestVectors.publicKey1())
        val gscKroots = listOf(captureGscBuiltInKroot())

        val splitTotal = pages.first().gst.totalSeconds + 120L
        val s1Pages = pages.filter { it.gst.totalSeconds < splitTotal }
        val s2Pages = pages.filter { it.gst.totalSeconds >= splitTotal }
        val capture = runSession1(s1Pages, gscRoot, gscPubKeys, gscKroots)

        val targetSvn = findCrossAuthTargetInFirstSubframe(
            s2Pages, gscRoot, gscPubKeys, capture.storedKey, gscKroots, capture.exportedNavData
        )
        val storedCed = parseExportedNavData(capture.exportedNavData)[targetSvn]!!
        val singleStored = singleEntryExport(capture.exportedNavData, targetSvn)
        val s2FirstSf = s2Pages.first().gst.subframe()
        val twoSfEnd = s2FirstSf.addSubframes(2).totalSeconds

        val liveNonCed = s2Pages.first {
            it.svn == targetSvn &&
                it.gst.totalSeconds >= twoSfEnd &&
                it.page.wordType !in 1..5 &&
                it.page.wordType != 63
        }
        val nextGst = liveNonCed.gst.addSeconds(2)

        // Extract exact matching live words WT 1..5 from storedCed.bits
        val matchingWords = reconstructCedWords(storedCed.bits)

        fun createAuthenticatedStoredEngine(): OsnmaEngine {
            val engine = OsnmaEngine(
                merkleRoot = gscRoot,
                initialKeys = gscPubKeys,
                storedKey = capture.storedKey,
                builtInKroots = gscKroots,
                storedNavData = singleStored
            )
            for (p in s2Pages) {
                if (p.gst.totalSeconds >= twoSfEnd) break
                if (p.svn == targetSvn) continue
                engine.feedPage(p.svn, p.gst, p.page)
            }
            assertTrue(engine.feedPage(targetSvn, liveNonCed.gst, liveNonCed.page))
            val sat = engine.status().satellites.first { it.svn == targetSvn }
            assertTrue(sat.cedCurrent)
            assertTrue(sat.cedAuthenticated)
            assertTrue(targetSvn in parseExportedNavData(engine.exportNavData()))
            return engine
        }

        // Case 4a: Live WT 1..4 with a different IODnav immediately evicts stored candidate
        // and subsequent tags do not retry the evicted block.
        for (wt in 1..4) {
            val engine = createAuthenticatedStoredEngine()
            val diffIodWord = matchingWords[wt - 1].copyOf()
            val newIod = (storedCed.iod + 1) and 0x3FF
            Bits.write(diffIodWord, 6, 10, newIod.toLong())
            assertTrue(engine.feedPage(targetSvn, nextGst, buildNominalPage(diffIodWord)))

            val satAfter = engine.status().satellites.first { it.svn == targetSvn }
            assertFalse("WT $wt diff IOD should clear cedCurrent", satAfter.cedCurrent)
            assertFalse("WT $wt diff IOD should clear cedAuthenticated", satAfter.cedAuthenticated)
            assertFalse(
                "WT $wt diff IOD should evict from exportNavData",
                targetSvn in parseExportedNavData(engine.exportNavData())
            )

            val okBefore = engine.optimizationStatistics.storedNavCandidatesOk
            val rejBefore = engine.optimizationStatistics.storedNavCandidatesRejected
            val fourSfEnd = s2FirstSf.addSubframes(4).totalSeconds
            for (p in s2Pages) {
                if (p.gst.totalSeconds < twoSfEnd) continue
                if (p.gst.totalSeconds >= fourSfEnd) break
                if (p.svn == targetSvn) continue
                engine.feedPage(p.svn, p.gst, p.page)
            }
            assertEquals(okBefore, engine.optimizationStatistics.storedNavCandidatesOk)
            assertEquals(rejBefore, engine.optimizationStatistics.storedNavCandidatesRejected)
        }

        // Case 4b: Live WT 5 with a flipped bit in [6..73) immediately evicts stored candidate
        run {
            val engine = createAuthenticatedStoredEngine()
            val diffWt5 = matchingWords[4].copyOf()
            Bits.set(diffWt5, 50, 1 - Bits.get(diffWt5, 50))
            assertTrue(engine.feedPage(targetSvn, nextGst, buildNominalPage(diffWt5)))

            val satAfter = engine.status().satellites.first { it.svn == targetSvn }
            assertFalse(satAfter.cedCurrent)
            assertFalse(satAfter.cedAuthenticated)
            assertFalse(targetSvn in parseExportedNavData(engine.exportNavData()))
        }

        // Case 4c: Live WT 5 where ONLY WN/TOW/spare bits (73..127) differ -> NO eviction
        run {
            val engine = createAuthenticatedStoredEngine()
            val wt5DifferentTime = matchingWords[4].copyOf()
            Bits.write(wt5DifferentTime, 73, 12, (nextGst.wn + 1).toLong())
            Bits.write(wt5DifferentTime, 85, 20, ((nextGst.tow + 60) % Gst.SECS_IN_WEEK).toLong())
            Bits.set(wt5DifferentTime, 120, 1)
            assertTrue(engine.feedPage(targetSvn, nextGst, buildNominalPage(wt5DifferentTime)))

            val satAfter = engine.status().satellites.first { it.svn == targetSvn }
            assertTrue(satAfter.cedCurrent)
            assertTrue(satAfter.cedAuthenticated)
            assertTrue(targetSvn in parseExportedNavData(engine.exportNavData()))
        }

        // Case 4d: Live WT 1..4 with SAME IODnav and identical bits -> NO eviction, cedCurrent true
        run {
            val engine = createAuthenticatedStoredEngine()
            for (wt in 1..4) {
                assertTrue(
                    engine.feedPage(
                        targetSvn,
                        nextGst.addSeconds(2L * (wt - 1)),
                        buildNominalPage(matchingWords[wt - 1])
                    )
                )
            }
            val satAfter = engine.status().satellites.first { it.svn == targetSvn }
            assertTrue(satAfter.cedCurrent)
            assertTrue(satAfter.cedAuthenticated)
            assertTrue(targetSvn in parseExportedNavData(engine.exportNavData()))

            // Case 4e: Complete live takeover (WT 5 completes latestCed):
            // matching live WT 5 keeps cedCurrent true; then a changed live WT 1 breaks match
            assertTrue(
                engine.feedPage(
                    targetSvn,
                    nextGst.addSeconds(8L),
                    buildNominalPage(matchingWords[4])
                )
            )
            val satLiveMatched = engine.status().satellites.first { it.svn == targetSvn }
            assertTrue(satLiveMatched.cedCurrent)
            assertTrue(satLiveMatched.cedAuthenticated)

            // Now feed a new complete live block with a different IOD so latestCed != s.ced
            val newIod = (storedCed.iod + 7) and 0x3FF
            val newLiveWords = buildCedWords(newIod, seed = 0x70)
            for (i in newLiveWords.indices) {
                assertTrue(
                    engine.feedPage(
                        targetSvn,
                        nextGst.addSeconds(30L + 2L * i),
                        buildNominalPage(newLiveWords[i])
                    )
                )
            }
            val satLiveDiverged = engine.status().satellites.first { it.svn == targetSvn }
            assertFalse(satLiveDiverged.cedCurrent)
            assertFalse(satLiveDiverged.cedAuthenticated)
            val exportedAfterTakeover = parseExportedNavData(engine.exportNavData())[targetSvn]
            assertNotNull(exportedAfterTakeover)
            assertEquals(newIod, exportedAfterTakeover!!.iod)
        }
    }

    // ------------------------------------------------------------------------------------------
    // 5. Security Rule 1, TimeSync, ADKD 12 Slow MAC, COP, Alert Message, 4h expiry, validation
    // ------------------------------------------------------------------------------------------

    @Test
    fun securityRule1_timeSyncAndSlowMacBoundaries() {
        val sf0 = Gst(1400, 0)
        val sfTag = Gst(1400, 30) // msg = 1; MACLT 34: slot 2 = F00E, slot 3 = F12S, slot 5 = F12E
        val sfKeyFast = Gst(1400, 60)
        val sfKeySlow = Gst(1400, 360) // sfTag + 330 s (11 subframes later)
        val nmaHeaderOp = ((NmaStatus.OPERATIONAL.ordinal shl 6) or (1 shl 4) or
            (Cpks.NOMINAL.ordinal shl 1)).toByte()

        val chain = TeslaChain(
            chainId = 1,
            hashFunction = HashFunction.SHA_256,
            macFunction = MacFunction.HMAC_SHA_256,
            keySizeBytes = 16,
            tagSizeBits = 40,
            macLookupTable = 34,
            alpha = 0x112233445566L
        )
        // Verify keyFirstPage == 10 so keyDisclosure = keySf + 21
        assertEquals(10, chain.keyFirstPage)

        val kSlow = TeslaKey(Bits.fromHex("0123456789ABCDEF1020304050607080"), chain, sfKeySlow)
        val kFast = kSlow.derive(10) // sfKeyFast = sfTag + 30
        val k0 = kFast.derive(2) // sf0 = sfTag - 30

        val prna = 5
        val prnd = 6
        val cedWords = buildCedWords(iod = 55, seed = 0x30)
        val store = NavDataStore()
        cedWords.forEach { store.feed(prnd, sf0, it) }
        val exportedCed = store.exportNavData(sf0)
        val cedBits = store.cedAndStatus(prnd, sf0)!!.bits

        // Build MACK for sfTag carrying:
        // - slot 2 (F00E fixed ADKD 0 cross-auth for prnd=6, cop=2, ctr=3) authenticated by kFast
        // - slot 5 (F12E fixed ADKD 12 Slow MAC cross-auth for prnd=6, cop=2, ctr=6) by kSlow
        val mackSfTag = ByteArray(SubframeLayout.MACK_BYTES)
        val step = chain.tagSizeBits + 16
        populateValidMaclt34TagInfos(mackSfTag, chain, prna, sfTag, unusedCrossSvn = 30)
        writeTag(
            mack = mackSfTag,
            slotIndex = 2,
            step = step,
            tagSizeBits = chain.tagSizeBits,
            prnd = prnd,
            prna = prna,
            adkdCode = 0,
            cop = 2,
            gstTag = sfTag,
            key = kFast,
            cedBits = cedBits
        )
        writeTag(
            mack = mackSfTag,
            slotIndex = 5,
            step = step,
            tagSizeBits = chain.tagSizeBits,
            prnd = prnd,
            prna = prna,
            adkdCode = 12,
            cop = 2,
            gstTag = sfTag,
            key = kSlow,
            cedBits = cedBits
        )
        writeMacseq(mackSfTag, chain, prna, sfTag, kFast)

        val mackFastKey = ByteArray(SubframeLayout.MACK_BYTES).also {
            Bits.copy(kFast.data, 0, it, chain.keyOffsetBits, chain.keySizeBits)
        }
        val mackSlowKey = ByteArray(SubframeLayout.MACK_BYTES).also {
            Bits.copy(kSlow.data, 0, it, chain.keyOffsetBits, chain.keySizeBits)
        }

        fun runBoundary(
            timeSync: TimeSync,
            sessionStartOffsetSeconds: Long,
            includeSlowKey: Boolean
        ): OsnmaEngine {
            val engine = OsnmaEngine(
                merkleRoot = null,
                storedKey = k0.toStored(),
                timeSync = timeSync,
                storedNavData = exportedCed
            )
            // First valid page stamps the session-start anchor cleanly without nav/OSNMA data
            assertTrue(
                engine.feedPage(
                    prnd,
                    sfTag.addSeconds(sessionStartOffsetSeconds),
                    buildDummyPage()
                )
            )
            // Deliver sfTag MACK from prna
            for (p in 0 until SubframeLayout.PAGES) {
                val hdr = if (p == 0) nmaHeaderOp else 0x01
                val mackSlice = mackSfTag.copyOfRange(p * 4, p * 4 + 4)
                engine.feedPage(
                    prna,
                    sfTag.addSeconds(1 + 2 * p),
                    buildNominalPage(ByteArray(16), hdr, mackSlice)
                )
            }
            // Deliver sfKeyFast carrying kFast
            for (p in 0 until SubframeLayout.PAGES) {
                val hdr = if (p == 0) nmaHeaderOp else 0x01
                val mackSlice = mackFastKey.copyOfRange(p * 4, p * 4 + 4)
                engine.feedPage(
                    prna,
                    sfKeyFast.addSeconds(1 + 2 * p),
                    buildNominalPage(ByteArray(16), hdr, mackSlice)
                )
            }
            if (includeSlowKey) {
                // Deliver sfKeySlow carrying kSlow (11 subframes after sfTag, within depth 13)
                for (p in 0 until SubframeLayout.PAGES) {
                    val hdr = if (p == 0) nmaHeaderOp else 0x01
                    val mackSlice = mackSlowKey.copyOfRange(p * 4, p * 4 + 4)
                    engine.feedPage(
                        prna,
                        sfKeySlow.addSeconds(1 + 2 * p),
                        buildNominalPage(ByteArray(16), hdr, mackSlice)
                    )
                }
            }
            engine.flushSubframe()
            return engine
        }

        // 5a) TimeSync.FULL exact boundary: keyDisclosure - 30 = (sfTag + 51) - 30 = sfTag + 21
        //     Page 9 (sfTag + 19) -> allowed; Page 10 (sfTag + 21) -> rejected (0 trials)
        val fullAllowed = runBoundary(TimeSync.FULL, 19L, includeSlowKey = false)
        assertEquals(1, fullAllowed.optimizationStatistics.storedNavCandidatesOk)
        assertEquals(0, fullAllowed.optimizationStatistics.storedNavCandidatesRejected)
        assertEquals(1, fullAllowed.statistics.tagsOkAdkd0)
        assertEquals(0, fullAllowed.statistics.tagsFailed)
        assertTrue(fullAllowed.status().satellites.first { it.svn == prnd }.cedAuthenticated)

        val fullRejected = runBoundary(TimeSync.FULL, 21L, includeSlowKey = false)
        assertEquals(0, fullRejected.optimizationStatistics.storedNavCandidatesOk)
        assertEquals(0, fullRejected.optimizationStatistics.storedNavCandidatesRejected)
        assertEquals(0, fullRejected.statistics.tagsOkAdkd0)
        assertEquals(0, fullRejected.statistics.tagsFailed)
        assertTrue(fullRejected.status().authenticatedSatellites.isEmpty())

        // 5b) TimeSync.NONE: 0 stored candidate trials, 0 authenticated
        val noneEngine = runBoundary(TimeSync.NONE, 1L, includeSlowKey = true)
        assertEquals(0, noneEngine.optimizationStatistics.storedNavCandidatesOk)
        assertEquals(0, noneEngine.optimizationStatistics.storedNavCandidatesRejected)
        assertEquals(0, noneEngine.statistics.tagsOk)
        assertTrue(noneEngine.status().authenticatedSatellites.isEmpty())
        assertTrue(noneEngine.statistics.teslaKeysVerified >= 1)

        // 5c) TimeSync.SLOW_MAC_ONLY + ADKD 12 exact boundary:
        //     keyDisclosure - 330 = (sfTag + 330 + 21) - 330 = sfTag + 21
        //     Page 9 (sfTag + 19) -> allowed; Page 10 (sfTag + 21) -> rejected (0 trials)
        val slowAllowed = runBoundary(TimeSync.SLOW_MAC_ONLY, 19L, includeSlowKey = true)
        assertEquals(1, slowAllowed.optimizationStatistics.storedNavCandidatesOk)
        assertEquals(0, slowAllowed.optimizationStatistics.storedNavCandidatesRejected)
        assertEquals(0, slowAllowed.statistics.tagsOkAdkd0)
        assertEquals(1, slowAllowed.statistics.tagsOkAdkd12)
        assertEquals(0, slowAllowed.statistics.tagsFailed)
        assertTrue(slowAllowed.status().satellites.first { it.svn == prnd }.cedAuthenticated)

        val slowRejected = runBoundary(TimeSync.SLOW_MAC_ONLY, 21L, includeSlowKey = true)
        assertEquals(0, slowRejected.optimizationStatistics.storedNavCandidatesOk)
        assertEquals(0, slowRejected.optimizationStatistics.storedNavCandidatesRejected)
        assertEquals(0, slowRejected.statistics.tagsOkAdkd12)
        assertEquals(0, slowRejected.statistics.tagsFailed)
        assertTrue(slowRejected.status().authenticatedSatellites.isEmpty())

        // 5d) ADKD 12 under TimeSync.FULL: keyDisclosure - 30 = sfTag + 321, so sessionStart =
        //     sfTag + 21 skips ADKD 0 (>= sfTag + 21) yet verifies ADKD 12 (< sfTag + 321),
        //     while sessionStart = sfTag + 321 rejects ADKD 12 with 0 trials.
        val fullSlowMacOk = runBoundary(TimeSync.FULL, 21L, includeSlowKey = true)
        assertEquals(0, fullSlowMacOk.statistics.tagsOkAdkd0)
        assertEquals(1, fullSlowMacOk.statistics.tagsOkAdkd12)
        assertEquals(1, fullSlowMacOk.optimizationStatistics.storedNavCandidatesOk)
        assertEquals(0, fullSlowMacOk.statistics.tagsFailed)
        assertTrue(fullSlowMacOk.status().satellites.first { it.svn == prnd }.cedAuthenticated)

        val fullSlowMacRejected = runBoundary(TimeSync.FULL, 321L, includeSlowKey = true)
        assertEquals(0, fullSlowMacRejected.statistics.tagsOkAdkd0)
        assertEquals(0, fullSlowMacRejected.statistics.tagsOkAdkd12)
        assertEquals(0, fullSlowMacRejected.optimizationStatistics.storedNavCandidatesOk)
        assertEquals(0, fullSlowMacRejected.optimizationStatistics.storedNavCandidatesRejected)
    }

    /**
     * Rule 1 hardening: an initial page with `timeCertain == false` must not stamp the
     * session-start anchor or prematurely relax the key-disclosure boundary; the first
     * `timeCertain == true` page sets the anchor.
     */
    @Test
    fun securityRule1_uncertainFirstPage_doesNotRelaxSessionStartBoundary() {
        val sf0 = Gst(1400, 0)
        val sfTag = Gst(1400, 30)
        val sfKey = Gst(1400, 60)
        val nmaHeaderOp = ((NmaStatus.OPERATIONAL.ordinal shl 6) or (1 shl 4) or
            (Cpks.NOMINAL.ordinal shl 1)).toByte()
        val chain = TeslaChain(
            chainId = 1,
            hashFunction = HashFunction.SHA_256,
            macFunction = MacFunction.HMAC_SHA_256,
            keySizeBytes = 16,
            tagSizeBits = 40,
            macLookupTable = 34,
            alpha = 0x112233445566L
        )
        val kKey = TeslaKey(Bits.fromHex("0123456789ABCDEF1020304050607080"), chain, sfKey)
        val k0 = kKey.derive(2)

        val prna = 5
        val prnd = 6
        val store = NavDataStore()
        buildCedWords(iod = 55, seed = 0x30).forEach { store.feed(prnd, sf0, it) }
        val exportedCed = store.exportNavData(sf0)
        val cedBits = store.cedAndStatus(prnd, sf0)!!.bits

        val mackSfTag = ByteArray(SubframeLayout.MACK_BYTES)
        populateValidMaclt34TagInfos(mackSfTag, chain, prna, sfTag, unusedCrossSvn = 30)
        writeTag(
            mackSfTag, 2, chain.tagSizeBits + 16, chain.tagSizeBits,
            prnd, prna, 0, 2, sfTag, kKey, cedBits
        )
        writeMacseq(mackSfTag, chain, prna, sfTag, kKey)
        val mackSfKey = ByteArray(SubframeLayout.MACK_BYTES).also {
            Bits.copy(kKey.data, 0, it, chain.keyOffsetBits, chain.keySizeBits)
        }

        fun runWithUncertainFirstPage(certainStartOffset: Long): OsnmaEngine {
            val engine = OsnmaEngine(
                merkleRoot = null,
                storedKey = k0.toStored(),
                storedNavData = exportedCed
            )
            // Uncertain early page at sfTag + 1 must NOT stamp the session-start anchor
            assertTrue(
                engine.feedPage(prnd, sfTag.addSeconds(1), buildDummyPage(), timeCertain = false)
            )
            // First certain page sets the session-start anchor
            assertTrue(
                engine.feedPage(
                    prnd,
                    sfTag.addSeconds(certainStartOffset),
                    buildDummyPage(),
                    timeCertain = true
                )
            )
            feedSubframeMack(engine, prna, sfTag, nmaHeaderOp, mackSfTag)
            feedSubframeMack(engine, prna, sfKey, nmaHeaderOp, mackSfKey)
            engine.flushSubframe()
            return engine
        }

        // Certain start at page 10 (sfTag + 21): blocked despite earlier uncertain page at sfTag+1
        val blocked = runWithUncertainFirstPage(21L)
        assertEquals(0, blocked.optimizationStatistics.storedNavCandidatesOk)
        assertEquals(0, blocked.optimizationStatistics.storedNavCandidatesRejected)
        assertEquals(0, blocked.statistics.tagsOkAdkd0)

        // Certain start at page 9 (sfTag + 19) -> allowed
        val allowed = runWithUncertainFirstPage(19L)
        assertEquals(1, allowed.optimizationStatistics.storedNavCandidatesOk)
        assertEquals(1, allowed.statistics.tagsOkAdkd0)
        assertTrue(allowed.hasStoredCedAuth(prnd))
        assertFalse(allowed.hasLiveCedAuth(prnd))
    }

    /**
     * End-to-end verification of:
     * 1. `hasLiveNav == true` COP check: when an older complete live CED exists (`maxAge+1 > cop`)
     *    and `!copCovers(gstTag, cop, stored.lastSubframe)`, the stored candidate is skipped (0
     *    trials); without a complete live CED (`hasLiveNav == false`), it is tried.
     * 2. Derived skipped TESLA keys enforce Rule 1 against each derived key's own `gstSubframe`.
     */
    @Test
    fun hasLiveNavCopSkip_andDerivedSkippedKeyRule1Boundary() {
        val nmaHeaderOp = ((NmaStatus.OPERATIONAL.ordinal shl 6) or (1 shl 4) or
            (Cpks.NOMINAL.ordinal shl 1)).toByte()
        val chain = TeslaChain(
            chainId = 1,
            hashFunction = HashFunction.SHA_256,
            macFunction = MacFunction.HMAC_SHA_256,
            keySizeBytes = 16,
            tagSizeBits = 40,
            macLookupTable = 34,
            alpha = 0x445566778899L
        )
        val prna = 5
        val prnd = 6
        val sf0 = Gst(1400, 0)
        val cedWords = buildCedWords(iod = 66, seed = 0x25)
        val store = NavDataStore()
        cedWords.forEach { store.feed(prnd, sf0, it) }
        val exported = store.exportNavData(sf0)
        val cedBits = store.cedAndStatus(prnd, sf0)!!.bits

        // Part 1: hasLiveNav == true vs false at sfTag = sf5 (cop = 2, live CED at sf1 -> maxAge=3)
        val sf1 = Gst(1400, 30)
        val sf5 = Gst(1400, 150)
        val sf6 = Gst(1400, 180)
        val k6 = TeslaKey(Bits.fromHex("A0A1A2A3A4A5A6A7A8A9AAABACADAEAF"), chain, sf6)
        val k0Part1 = k6.derive(6)

        val mackSf5 = ByteArray(SubframeLayout.MACK_BYTES)
        populateValidMaclt34TagInfos(mackSf5, chain, prna, sf5, unusedCrossSvn = 30)
        // sf5 has msg = (150 / 30) % 2 = 1 -> slot 2 is fixed F00E; cop = 2 misses sf0 and sf1
        writeTag(
            mackSf5, 2, chain.tagSizeBits + 16, chain.tagSizeBits,
            prnd, prna, 0, 2, sf5, k6, cedBits
        )
        writeMacseq(mackSf5, chain, prna, sf5, k6)
        val mackSf6 = ByteArray(SubframeLayout.MACK_BYTES).also {
            Bits.copy(k6.data, 0, it, chain.keyOffsetBits, chain.keySizeBits)
        }

        fun runCopCase(completeLiveAtSf1: Boolean): OsnmaEngine {
            val engine = OsnmaEngine(
                merkleRoot = null,
                storedKey = k0Part1.toStored(),
                storedNavData = exported
            )
            // Feed WT 1..5 (complete live CED) or WT 1..4 only (incomplete, hasLiveNav == false)
            val wordCount = if (completeLiveAtSf1) 5 else 4
            for (i in 0 until wordCount) {
                assertTrue(
                    engine.feedPage(prnd, sf1.addSeconds(1 + 2 * i), buildNominalPage(cedWords[i]))
                )
            }
            feedSubframeMack(engine, prna, sf5, nmaHeaderOp, mackSf5)
            feedSubframeMack(engine, prna, sf6, nmaHeaderOp, mackSf6)
            engine.flushSubframe()
            return engine
        }

        // With complete live CED at sf1 (hasLiveNav == true, maxAge+1 = 4 > cop = 2) and
        // !copCovers(sf5, 2, sf0): stored candidate is skipped with 0 trials
        val withLiveNav = runCopCase(completeLiveAtSf1 = true)
        assertEquals(0, withLiveNav.optimizationStatistics.storedNavCandidatesOk)
        assertEquals(0, withLiveNav.optimizationStatistics.storedNavCandidatesRejected)
        assertEquals(0, withLiveNav.statistics.tagsOkAdkd0)

        // Without complete live CED (hasLiveNav == false): stored candidate is tried and verifies
        val withoutLiveNav = runCopCase(completeLiveAtSf1 = false)
        assertEquals(1, withoutLiveNav.optimizationStatistics.storedNavCandidatesOk)
        assertEquals(1, withoutLiveNav.statistics.tagsOkAdkd0)
        assertTrue(withoutLiveNav.hasStoredCedAuth(prnd))
        assertFalse(withoutLiveNav.hasLiveCedAuth(prnd))

        // Part 2: Derived skipped key k2 (sf2) vs received key k3 (sf3) at sessionStart = sf1+21
        // - k2 disclosure - 30 = (60 + 21) - 30 = 51 == sessionStart -> sf1 tag BLOCKED (0 trials)
        // - k3 disclosure - 30 = (90 + 21) - 30 = 81 > sessionStart -> sf2 tag ALLOWED (1 OK)
        val sf2 = Gst(1400, 60)
        val sf3 = Gst(1400, 90)
        val k3 = TeslaKey(Bits.fromHex("B0B1B2B3B4B5B6B7B8B9BABBBCBDBEBF"), chain, sf3)
        val k2 = k3.previous()
        val k0Part2 = k2.derive(2)

        val mackSf1 = ByteArray(SubframeLayout.MACK_BYTES)
        populateValidMaclt34TagInfos(mackSf1, chain, prna, sf1, unusedCrossSvn = 30)
        writeTag(
            mackSf1, 2, chain.tagSizeBits + 16, chain.tagSizeBits,
            prnd, prna, 0, 2, sf1, k2, cedBits
        )
        writeMacseq(mackSf1, chain, prna, sf1, k2)

        // sf2 (msg = 0): fixed slot 5 is F00E; omit k2 key pages (10..14) so k2 is derived from k3
        val mackSf2 = ByteArray(SubframeLayout.MACK_BYTES)
        populateValidMaclt34TagInfos(mackSf2, chain, prna, sf2, unusedCrossSvn = 30)
        writeTag(
            mackSf2, 5, chain.tagSizeBits + 16, chain.tagSizeBits,
            prnd, prna, 0, 2, sf2, k3, cedBits
        )
        writeMacseq(mackSf2, chain, prna, sf2, k3)

        val mackSf3 = ByteArray(SubframeLayout.MACK_BYTES).also {
            Bits.copy(k3.data, 0, it, chain.keyOffsetBits, chain.keySizeBits)
        }

        val skippedEngine = OsnmaEngine(
            merkleRoot = null,
            storedKey = k0Part2.toStored(),
            storedNavData = exported
        )
        // Stamp the session-start anchor at sf1 + 21 (page 10 of sf1)
        assertTrue(skippedEngine.feedPage(prnd, sf1.addSeconds(21), buildDummyPage()))
        feedSubframeMack(skippedEngine, prna, sf1, nmaHeaderOp, mackSf1)
        // Deliver pages 0..10 of sf2 (all tags including slot 5 bits 280..335, but missing
        // TESLA key pages 11..14 so k2 cannot be assembled or searched and must be derived)
        for (p in 0..10) {
            val hdr = if (p == 0) nmaHeaderOp else 0x01
            val slice = mackSf2.copyOfRange(p * 4, p * 4 + 4)
            skippedEngine.feedPage(
                prna,
                sf2.addSeconds(1 + 2 * p),
                buildNominalPage(ByteArray(16), hdr, slice)
            )
        }
        // Deliver sf3 carrying k3: validates k3 and derives skipped k2 for sf1
        feedSubframeMack(skippedEngine, prna, sf3, nmaHeaderOp, mackSf3)
        skippedEngine.flushSubframe()

        // Only sf2's tag (key k3) passes; sf1's tag (derived skipped key k2) has 0 trials
        assertEquals(1, skippedEngine.statistics.teslaKeysVerified)
        assertEquals(1, skippedEngine.optimizationStatistics.storedNavCandidatesOk)
        assertEquals(0, skippedEngine.optimizationStatistics.storedNavCandidatesRejected)
        assertEquals(1, skippedEngine.statistics.tagsOkAdkd0)
        assertEquals(sf2, skippedEngine.status().satellites.first { it.svn == prnd }.cedAuthGst)
    }

    @Test
    fun copCovers_boundaryCases() {
        val tag = Gst(1251, 277260)

        // cop == 0 (dummy tag) and negative cop never cover anything
        assertFalse(NavDataStore.copCovers(tag, 0, tag.addSeconds(-30)))
        assertFalse(NavDataStore.copCovers(tag, -1, tag.addSeconds(-30)))

        // Exact lower inclusive boundary: sent == gstTag - 30 * cop
        assertTrue(NavDataStore.copCovers(tag, 3, tag.addSeconds(-90)))
        // One subframe older than COP window: excluded
        assertFalse(NavDataStore.copCovers(tag, 3, tag.addSeconds(-120)))

        // Exact upper exclusive boundary: sent == gstTag is excluded, gstTag - 30 is included
        assertTrue(NavDataStore.copCovers(tag, 1, tag.addSeconds(-30)))
        assertFalse(NavDataStore.copCovers(tag, 1, tag))
        assertFalse(NavDataStore.copCovers(tag, 3, tag.addSeconds(30)))

        // Near WN 0 (no underflow / negative GST exception)
        assertTrue(NavDataStore.copCovers(Gst(0, 30), 5, Gst(0, 0)))
        assertFalse(NavDataStore.copCovers(Gst(0, 0), 1, Gst(0, 0)))

        // Across week rollover
        val rolloverTag = Gst(1252, 0)
        assertTrue(NavDataStore.copCovers(rolloverTag, 2, Gst(1251, Gst.SECS_IN_WEEK - 60)))
        assertFalse(NavDataStore.copCovers(rolloverTag, 2, Gst(1251, Gst.SECS_IN_WEEK - 90)))
    }

    @Test
    fun exportNavData_requiresCompleteIodConsistentBlock_andClearsOnAlertMessage() {
        val sf = Gst(1400, 30)
        val engine = OsnmaEngine(merkleRoot = null)
        val iod10Words = buildCedWords(iod = 10, seed = 0x10)

        // Incomplete WT 1..4 only (missing WT 5) -> not exported
        for (i in 0 until 4) {
            assertTrue(
                engine.feedPage(7, sf.addSeconds(1 + 2 * i), buildNominalPage(iod10Words[i]))
            )
        }
        assertEquals("", engine.exportNavData())

        // Mixed-IOD WT 1..4 + WT 5 -> not exported
        val mixedEngine = OsnmaEngine(merkleRoot = null)
        val iod11Words = buildCedWords(iod = 11, seed = 0x20)
        assertTrue(mixedEngine.feedPage(7, sf.addSeconds(1), buildNominalPage(iod10Words[0])))
        assertTrue(mixedEngine.feedPage(7, sf.addSeconds(3), buildNominalPage(iod10Words[1])))
        assertTrue(mixedEngine.feedPage(7, sf.addSeconds(5), buildNominalPage(iod10Words[2])))
        assertTrue(mixedEngine.feedPage(7, sf.addSeconds(7), buildNominalPage(iod11Words[3])))
        assertTrue(mixedEngine.feedPage(7, sf.addSeconds(9), buildNominalPage(iod10Words[4])))
        assertEquals("", mixedEngine.exportNavData())

        // Completing WT 4 with matching IOD 10 produces a valid export
        assertTrue(mixedEngine.feedPage(7, sf.addSeconds(11), buildNominalPage(iod10Words[3])))
        val exported = parseExportedNavData(mixedEngine.exportNavData())
        assertEquals(setOf(7), exported.keys)
        assertEquals(10, exported[7]!!.iod)

        // OSNMA Alert Message clears stored/live exports and prevents further export
        val (alertRoot, alertPkr) = buildSyntheticAlertDsmPkr()
        var alertNotified = false
        val alertEngine = OsnmaEngine(
            merkleRoot = alertRoot,
            listener = object : OsnmaEngine.Listener {
                override fun onAlertMessage() {
                    alertNotified = true
                }
            },
            storedNavData = mixedEngine.exportNavData()
        )
        // Also feed complete live CED for another satellite before the alert
        for (i in iod11Words.indices) {
            alertEngine.feedPage(8, sf.addSeconds(1 + 2 * i), buildNominalPage(iod11Words[i]))
        }
        assertEquals(setOf(7, 8), parseExportedNavData(alertEngine.exportNavData()).keys)

        // Deliver all 13 blocks (dsmId = 12, blockId = 0..12) of the Merkle-verified Alert DSM-PKR
        val alertSf = sf.addSubframes(1)
        val nmaHeader = ((NmaStatus.OPERATIONAL.ordinal shl 6) or (1 shl 4) or
            (Cpks.NOMINAL.ordinal shl 1)).toByte()
        // Non-zero MACK placeholder ensures osnmaEmpty is false even when HKROOT bytes are 0x00
        val nonZeroMack = byteArrayOf(0, 0, 0, 1)
        for (blockId in 0 until 13) {
            val svn = blockId + 1
            alertEngine.feedPage(
                svn,
                alertSf.addSeconds(1),
                buildNominalPage(ByteArray(16), nmaHeader, nonZeroMack)
            )
            val dsmHdr = ((12 shl 4) or blockId).toByte()
            alertEngine.feedPage(
                svn,
                alertSf.addSeconds(3),
                buildNominalPage(ByteArray(16), dsmHdr, nonZeroMack)
            )
            for (idx in 0 until 13) {
                val value = alertPkr[blockId * 13 + idx]
                alertEngine.feedPage(
                    svn,
                    alertSf.addSeconds(5 + 2 * idx),
                    buildNominalPage(ByteArray(16), value, nonZeroMack)
                )
            }
        }
        assertTrue(alertNotified)
        assertTrue(alertEngine.status().alertMessage)
        assertEquals(OsnmaStatus.Phase.ALERT, alertEngine.status().phase)
        assertEquals("", alertEngine.exportNavData())
        // Even feeding fresh live CED blocks after an alert must still export ""
        for (i in iod10Words.indices) {
            alertEngine.feedPage(9, alertSf.addSeconds(31 + 2 * i), buildNominalPage(iod10Words[i]))
        }
        assertEquals("", alertEngine.exportNavData())
    }

    @Test
    fun gstFourHourExpiryBoundaries_pruneExportAndVerification() {
        val baseSf = Gst(1400, 18000)
        val prna = 5
        val prnd = 6
        val cedWords = buildCedWords(iod = 99, seed = 0x40)
        val refStore = NavDataStore()
        cedWords.forEach { refStore.feed(prnd, baseSf, it) }
        val exported = refStore.exportNavData(baseSf)
        val cedBits = refStore.cedAndStatus(prnd, baseSf)!!.bits

        // Unit check on NavDataStore pruning and export
        fun checkStoreAt(deltaSeconds: Long, expectKept: Boolean) {
            val s = NavDataStore()
            s.importStoredNavData(exported)
            val sf = baseSf.addSeconds(deltaSeconds)
            s.pruneStoredAtSessionStart(sf)
            if (expectKept) {
                assertNotNull("Expected kept at delta=${deltaSeconds}s", s.storedCandidate(prnd))
                assertTrue(
                    "Expected exported at delta=${deltaSeconds}s",
                    prnd in parseExportedNavData(s.exportNavData(sf))
                )
            } else {
                assertNull("Expected pruned at delta=${deltaSeconds}s", s.storedCandidate(prnd))
                assertEquals("", s.exportNavData(sf))
            }
        }
        checkStoreAt(0L, expectKept = true)
        checkStoreAt(NavDataStore.MAX_STORED_AGE_SECONDS, expectKept = true) // 14,400 s (4 h)
        checkStoreAt(NavDataStore.MAX_STORED_AGE_SECONDS + 30L, expectKept = false) // 14,430 s
        checkStoreAt(-30L, expectKept = false) // future

        // End-to-end verification in OsnmaEngine at age 0 s, 14,400 s, 14,430 s, and -30 s
        val chain = TeslaChain(
            chainId = 1,
            hashFunction = HashFunction.SHA_256,
            macFunction = MacFunction.HMAC_SHA_256,
            keySizeBytes = 16,
            tagSizeBits = 40,
            macLookupTable = 34,
            alpha = 0x223344556677L
        )
        val nmaHeaderOp = ((NmaStatus.OPERATIONAL.ordinal shl 6) or (1 shl 4) or
            (Cpks.NOMINAL.ordinal shl 1)).toByte()

        fun runEngineAtTagNavDelta(navDeltaSeconds: Long): OsnmaEngine {
            // Tag sits at gstTag = gstNav + 30; session starts at gstTag + 1
            // Wait: if navDelta == 0, sessionStartSf = baseSf + 30 -> age at session start = 30 s,
            // gstNav = baseSf -> navAge = 0 s.
            // To test exact sessionStart age == delta: set sfTag = baseSf + navDelta + 30 when
            // testing verification, OR start session at baseSf + delta with dummy page!
            val sfStart = baseSf.addSeconds(navDeltaSeconds)
            val sfTag = sfStart.addSubframes(1) // gstNav = sfStart -> age == navDeltaSeconds
            val sfKey = sfTag.addSubframes(1)
            val kKey = TeslaKey(Bits.fromHex("102030405060708090A0B0C0D0E0F001"), chain, sfKey)
            val kPrev = kKey.derive(2)

            val mackTag = ByteArray(SubframeLayout.MACK_BYTES)
            populateValidMaclt34TagInfos(mackTag, chain, prna, sfTag, unusedCrossSvn = 30)
            // Use slot 4 (msg == 1 -> F00E) or slot 5 (msg == 0 -> F00E) so it is always fixed F00E
            val msg = (sfTag.tow / 30) % 2
            val fixedSlot = if (msg == 0) 5 else 4
            writeTag(
                mack = mackTag,
                slotIndex = fixedSlot,
                step = chain.tagSizeBits + 16,
                tagSizeBits = chain.tagSizeBits,
                prnd = prnd,
                prna = prna,
                adkdCode = 0,
                cop = 2,
                gstTag = sfTag,
                key = kKey,
                cedBits = cedBits
            )
            writeMacseq(mackTag, chain, prna, sfTag, kKey)
            val mackKey = ByteArray(SubframeLayout.MACK_BYTES).also {
                Bits.copy(kKey.data, 0, it, chain.keyOffsetBits, chain.keySizeBits)
            }

            val engine = OsnmaEngine(
                merkleRoot = null,
                storedKey = kPrev.toStored(),
                storedNavData = exported
            )
            engine.feedPage(prnd, sfStart.addSeconds(1), buildDummyPage())
            for (p in 0 until SubframeLayout.PAGES) {
                val hdr = if (p == 0) nmaHeaderOp else 0x01
                engine.feedPage(
                    prna,
                    sfTag.addSeconds(1 + 2 * p),
                    buildNominalPage(ByteArray(16), hdr, mackTag.copyOfRange(p * 4, p * 4 + 4))
                )
            }
            for (p in 0 until SubframeLayout.PAGES) {
                val hdr = if (p == 0) nmaHeaderOp else 0x01
                engine.feedPage(
                    prna,
                    sfKey.addSeconds(1 + 2 * p),
                    buildNominalPage(ByteArray(16), hdr, mackKey.copyOfRange(p * 4, p * 4 + 4))
                )
            }
            engine.flushSubframe()
            return engine
        }

        // Age 0 s: kept, verified, exported
        val age0 = runEngineAtTagNavDelta(0L)
        assertEquals(1, age0.optimizationStatistics.storedNavCandidatesOk)
        assertTrue(prnd in parseExportedNavData(age0.exportNavData()))
        assertTrue(age0.status().satellites.first { it.svn == prnd }.cedAuthenticated)

        // Age 14,400 s (4 h): kept at session start, verified at gstNav = baseSf + 14,400 s,
        // and refreshed lastVerifiedNavGst keeps it within 4 h at sfKey (+60 s)
        val age4h = runEngineAtTagNavDelta(NavDataStore.MAX_STORED_AGE_SECONDS)
        assertEquals(1, age4h.optimizationStatistics.storedNavCandidatesOk)
        assertTrue(prnd in parseExportedNavData(age4h.exportNavData()))
        assertTrue(age4h.status().satellites.first { it.svn == prnd }.cedAuthenticated)

        // Age 14,430 s (> 4 h): pruned at session start, 0 trials, not exported
        val ageExpired = runEngineAtTagNavDelta(NavDataStore.MAX_STORED_AGE_SECONDS + 30L)
        assertEquals(0, ageExpired.optimizationStatistics.storedNavCandidatesOk)
        assertEquals(0, ageExpired.optimizationStatistics.storedNavCandidatesRejected)
        assertEquals("", ageExpired.exportNavData())

        // Age -30 s (future): pruned at session start, 0 trials, not exported
        val ageFuture = runEngineAtTagNavDelta(-30L)
        assertEquals(0, ageFuture.optimizationStatistics.storedNavCandidatesOk)
        assertEquals(0, ageFuture.optimizationStatistics.storedNavCandidatesRejected)
        assertEquals("", ageFuture.exportNavData())
    }

    @Test
    fun importStoredNavData_malformedInputsFailSilentlyWithoutPartialLoad() {
        val sf = Gst(1251, 277200)
        val cedWords = buildCedWords(iod = 42, seed = 0x15)
        val refStore = NavDataStore()
        cedWords.forEach { refStore.feed(11, sf, it) }
        val validEntry = refStore.exportNavData(sf)
        val validBits = refStore.cedAndStatus(11, sf)!!.bits
        val validHex = Bits.toHex(validBits)

        val badTrailing1 = validBits.copyOf().also { it[68] = (it[68].toInt() or 0x01).toByte() }
        val badTrailing2 = validBits.copyOf().also { it[68] = (it[68].toInt() or 0x02).toByte() }
        val badTrailing4 = validBits.copyOf().also { it[68] = (it[68].toInt() or 0x04).toByte() }

        // Flip 1 bit in each of the 4 embedded 10-bit IODnav fields (offsets 0, 120, 240, 362)
        val mismatchedIodHexes = intArrayOf(0, 120, 240, 362).map { offset ->
            val b = validBits.copyOf()
            Bits.set(b, offset + 3, 1 - Bits.get(b, offset + 3))
            Bits.toHex(b)
        }

        val malformedInputs = listOf(
            "",
            "   \t\n  ",
            "totally-garbage-input",
            "0@1251.277200:42:$validHex", // svn = 0
            "37@1251.277200:42:$validHex", // svn = 37
            "11@1251.31:42:$validHex", // non-subframe tow = 31
            "11@-1.277200:42:$validHex", // negative wn
            "11@4096.277200:42:$validHex", // wn past 12-bit Galileo range (0..4095)
            "11@1251.${Gst.SECS_IN_WEEK}:42:$validHex", // tow out of range
            "11@1251.277200:1024:$validHex", // iod = 1024
            "11@1251.277200:-1:$validHex", // iod = -1
            "11@1251.277200:42:${validHex.dropLast(2)}", // wrong hex length (68 bytes)
            "11@1251.277200:42:${validHex}00", // wrong hex length (70 bytes)
            "11@1251.277200:42:${validHex.dropLast(1)}", // odd hex length
            "11@1251.277200:42:ZZ${validHex.drop(2)}", // non-hex chars
            "11@1251.277200:42:+0${validHex.drop(2)}", // '+' char
            "11@1251.277200:42:-1${validHex.drop(2)}", // '-' char
            "11@1251.277200:42:${Bits.toHex(badTrailing1)}", // non-zero trailing bit 0
            "11@1251.277200:42:${Bits.toHex(badTrailing2)}", // non-zero trailing bit 1
            "11@1251.277200:42:${Bits.toHex(badTrailing4)}", // non-zero trailing bit 2
            "11@@1251.277200:42:$validHex", // duplicate '@'
            "11@1251.277200:42:$validHex:extra" // extra ':'
        ) + mismatchedIodHexes.map { "11@1251.277200:42:$it" }

        for (bad in malformedInputs) {
            val store = NavDataStore()
            store.importStoredNavData(bad)
            assertEquals(
                "Expected empty export for malformed input '$bad'",
                "",
                store.exportNavData(null)
            )

            // Atomicity: a valid entry followed by a malformed entry loads nothing
            if (bad.isNotBlank()) {
                val atomicStore = NavDataStore()
                atomicStore.importStoredNavData("$validEntry;$bad")
                assertNull(
                    "Expected atomic discard when valid entry precedes malformed '$bad'",
                    atomicStore.storedCandidate(11)
                )
                assertEquals("", atomicStore.exportNavData(null))
            }

            // OsnmaEngine constructor must also accept malformed storedNavData without throwing
            val engine = OsnmaEngine(merkleRoot = null, storedNavData = bad)
            assertEquals("", engine.exportNavData())
        }

        // Blank input must clear previously loaded stored candidates
        for (blank in listOf("", "   \t\n  ")) {
            val clearStore = NavDataStore()
            clearStore.importStoredNavData(validEntry)
            assertNotNull(clearStore.storedCandidate(11))
            clearStore.importStoredNavData(blank)
            assertNull(clearStore.storedCandidate(11))
            assertEquals("", clearStore.exportNavData(null))
        }

        // Duplicate SVN within a single serialized string must be rejected atomically
        val refStore12 = NavDataStore()
        buildCedWords(iod = 43, seed = 0x25).forEach { refStore12.feed(12, sf, it) }
        val validEntry12 = refStore12.exportNavData(sf)
        val dupStore = NavDataStore()
        dupStore.importStoredNavData(validEntry12)
        assertNotNull(dupStore.storedCandidate(12))
        dupStore.importStoredNavData("$validEntry12;$validEntry;$validEntry")
        assertNull(dupStore.storedCandidate(11))
        assertNull(dupStore.storedCandidate(12))
        assertEquals("", dupStore.exportNavData(null))
    }

    // ------------------------------------------------------------------------------------------
    // 6. OsnmaConfig.BASELINE parity
    // ------------------------------------------------------------------------------------------

    @Test
    fun baselineConfig_ignoresStoredNavDataWithExactParityAndEmptyExport() {
        val pages = loadGscPages()
        val gscRoot = Bits.fromHex(TestVectors.MERKLE_ROOT_1)
        val gscPubKeys = listOf(TestVectors.publicKey1())
        val gscKroots = listOf(captureGscBuiltInKroot())

        val splitTotal = pages.first().gst.totalSeconds + 120L
        val s1Pages = pages.filter { it.gst.totalSeconds < splitTotal }
        val s2Pages = pages.filter { it.gst.totalSeconds >= splitTotal }
        val capture = runSession1(s1Pages, gscRoot, gscPubKeys, gscKroots)
        assertTrue(capture.exportedNavData.isNotEmpty())

        val withSaved = OsnmaEngine(
            merkleRoot = gscRoot,
            initialKeys = gscPubKeys,
            storedKey = capture.storedKey,
            builtInKroots = gscKroots,
            config = OsnmaConfig.BASELINE,
            storedNavData = capture.exportedNavData
        )
        val withoutSaved = OsnmaEngine(
            merkleRoot = gscRoot,
            initialKeys = gscPubKeys,
            storedKey = capture.storedKey,
            builtInKroots = gscKroots,
            config = OsnmaConfig.BASELINE,
            storedNavData = null
        )

        for (p in s2Pages) {
            withSaved.feedPage(p.svn, p.gst, p.page)
            withoutSaved.feedPage(p.svn, p.gst, p.page)
        }
        withSaved.flushSubframe()
        withoutSaved.flushSubframe()

        val statusWith = withSaved.status()
        val statusWithout = withoutSaved.status()
        assertEquals(statusWithout.authenticatedSatellites, statusWith.authenticatedSatellites)
        assertEquals(statusWithout.phase, statusWith.phase)
        assertEquals(statusWithout.statistics, statusWith.statistics)
        assertEquals(withoutSaved.optimizationStatistics, withSaved.optimizationStatistics)
        assertEquals(
            statusWithout.events.map { Triple(it.gst, it.type, it.message) },
            statusWith.events.map { Triple(it.gst, it.type, it.message) }
        )
        assertEquals(0, withSaved.optimizationStatistics.storedNavCandidatesOk)
        assertEquals(0, withSaved.optimizationStatistics.storedNavCandidatesRejected)
        assertEquals("", withSaved.exportNavData())
    }

    // ------------------------------------------------------------------------------------------
    // 7. Regression tests: dynamic TimeSync, captureLiveCompleteCed, live invalidation,
    //    effectiveSubframe, mid-subframe gap=0s restart, out-of-order feed, warmStart->KROOT,
    //    and protocol coverage
    // ------------------------------------------------------------------------------------------

    @Test
    fun dynamicTimeSyncUpgrades_blockRule1BypassAndDoNotPruneUnderNone() {
        val sf0 = Gst(1400, 0)
        val sfTag = Gst(1400, 30) // msg = 1; MACLT 34: slot 2 = F00E, slot 5 = F12E
        val sfKeyFast = Gst(1400, 60)
        val sfKeySlow = Gst(1400, 360)
        val nmaHeaderOp = ((NmaStatus.OPERATIONAL.ordinal shl 6) or (1 shl 4) or
            (Cpks.NOMINAL.ordinal shl 1)).toByte()
        val chain = TeslaChain(
            chainId = 1,
            hashFunction = HashFunction.SHA_256,
            macFunction = MacFunction.HMAC_SHA_256,
            keySizeBytes = 16,
            tagSizeBits = 40,
            macLookupTable = 34,
            alpha = 0x112233445566L
        )
        val kSlow = TeslaKey(Bits.fromHex("0123456789ABCDEF1020304050607080"), chain, sfKeySlow)
        val kFast = kSlow.derive(10)
        val k0 = kFast.derive(2)

        val prna = 5
        val prnd = 6
        val store = NavDataStore()
        buildCedWords(iod = 55, seed = 0x30).forEach { store.feed(prnd, sf0, it) }
        val exportedCed = store.exportNavData(sf0)
        val cedBits = store.cedAndStatus(prnd, sf0)!!.bits

        val mackSfTag = ByteArray(SubframeLayout.MACK_BYTES)
        val step = chain.tagSizeBits + 16
        populateValidMaclt34TagInfos(mackSfTag, chain, prna, sfTag, unusedCrossSvn = 30)
        writeTag(
            mackSfTag, 2, step, chain.tagSizeBits,
            prnd, prna, 0, 2, sfTag, kFast, cedBits
        )
        writeTag(
            mackSfTag, 5, step, chain.tagSizeBits,
            prnd, prna, 12, 2, sfTag, kSlow, cedBits
        )
        writeMacseq(mackSfTag, chain, prna, sfTag, kFast)
        val mackFastKey = ByteArray(SubframeLayout.MACK_BYTES).also {
            Bits.copy(kFast.data, 0, it, chain.keyOffsetBits, chain.keySizeBits)
        }

        fun feedMackPages(engine: OsnmaEngine, subframe: Gst, mack: ByteArray, range: IntRange) {
            for (p in range) {
                val hdr = if (p == 0) nmaHeaderOp else 0x01
                engine.feedPage(
                    prna,
                    subframe.addSeconds(1 + 2 * p),
                    buildNominalPage(ByteArray(16), hdr, mack.copyOfRange(p * 4, p * 4 + 4))
                )
            }
        }

        // 7a) SLOW_MAC_ONLY -> FULL exploit reproduction:
        // Starting in SLOW_MAC_ONLY at sfTag + 1 and upgrading to FULL at page 10 (sfTag + 21)
        // must NOT authorize ADKD 0 against the backdated SLOW_MAC_ONLY anchor (0 trials).
        // Upgrading to FULL at sfTag + 321 (at kSlow's FULL boundary) still authorizes ADKD 12
        // via the earlier SLOW_MAC_ONLY anchor (sfTag + 1 < sfTag + 21).
        run {
            val engine = OsnmaEngine(
                merkleRoot = null,
                storedKey = k0.toStored(),
                timeSync = TimeSync.SLOW_MAC_ONLY,
                storedNavData = exportedCed
            )
            assertTrue(engine.feedPage(prnd, sfTag.addSeconds(1), buildDummyPage()))
            feedMackPages(engine, sfTag, mackSfTag, 0..9)
            engine.timeSync = TimeSync.FULL
            feedMackPages(engine, sfTag, mackSfTag, 10..14)
            feedKeyPages(engine, prna, sfKeyFast, chain, kFast)

            assertEquals(1, engine.statistics.teslaKeysVerified)
            assertEquals(0, engine.optimizationStatistics.storedNavCandidatesOk)
            assertEquals(0, engine.optimizationStatistics.storedNavCandidatesRejected)
            assertEquals(0, engine.statistics.tagsOkAdkd0)
            assertEquals(0, engine.statistics.mackFailed)
            assertTrue(engine.status().authenticatedSatellites.isEmpty())

            // Upgrade SLOW_MAC_ONLY -> FULL at sfTag + 321 (where sessionStartFullGst fails the
            // 30 s FULL margin for kSlow, so only the earlier SLOW_MAC_ONLY anchor authorizes it).
            val slowUpgrade = OsnmaEngine(
                merkleRoot = null,
                storedKey = k0.toStored(),
                timeSync = TimeSync.SLOW_MAC_ONLY,
                storedNavData = exportedCed
            )
            assertTrue(slowUpgrade.feedPage(prnd, sfTag.addSeconds(1), buildDummyPage()))
            feedSubframeMack(slowUpgrade, prna, sfTag, nmaHeaderOp, mackSfTag)
            feedKeyPages(slowUpgrade, prna, sfKeyFast, chain, kFast)
            slowUpgrade.timeSync = TimeSync.FULL
            assertTrue(slowUpgrade.feedPage(prnd, sfTag.addSeconds(321), buildDummyPage()))
            feedKeyPages(slowUpgrade, prna, sfKeySlow, chain, kSlow)

            assertEquals(1, slowUpgrade.optimizationStatistics.storedNavCandidatesOk)
            assertEquals(0, slowUpgrade.optimizationStatistics.storedNavCandidatesRejected)
            assertEquals(0, slowUpgrade.statistics.tagsOkAdkd0)
            assertEquals(1, slowUpgrade.statistics.tagsOkAdkd12)
            assertEquals(0, slowUpgrade.statistics.mackFailed)
            assertTrue(slowUpgrade.status().satellites.first { it.svn == prnd }.cedAuthenticated)
        }

        // 7b) NONE -> FULL exploit reproduction:
        // Early pages under NONE at sfTag + 1..19 followed by upgrade to FULL at page 10
        // (sfTag + 21) must NOT authenticate ADKD 0 (0 trials); upgrading before page 10
        // (at page 9, sfTag + 19) is permitted.
        run {
            val blocked = OsnmaEngine(
                merkleRoot = null,
                storedKey = k0.toStored(),
                timeSync = TimeSync.NONE,
                storedNavData = exportedCed
            )
            assertTrue(blocked.feedPage(prnd, sfTag.addSeconds(1), buildDummyPage()))
            feedMackPages(blocked, sfTag, mackSfTag, 0..9)
            blocked.timeSync = TimeSync.FULL
            feedMackPages(blocked, sfTag, mackSfTag, 10..14)
            feedSubframeMack(blocked, prna, sfKeyFast, nmaHeaderOp, mackFastKey)

            assertEquals(1, blocked.statistics.teslaKeysVerified)
            assertEquals(0, blocked.optimizationStatistics.storedNavCandidatesOk)
            assertEquals(0, blocked.optimizationStatistics.storedNavCandidatesRejected)
            assertEquals(0, blocked.statistics.tagsOkAdkd0)
            assertTrue(blocked.status().authenticatedSatellites.isEmpty())

            val allowed = OsnmaEngine(
                merkleRoot = null,
                storedKey = k0.toStored(),
                timeSync = TimeSync.NONE,
                storedNavData = exportedCed
            )
            assertTrue(allowed.feedPage(prnd, sfTag.addSeconds(1), buildDummyPage()))
            feedMackPages(allowed, sfTag, mackSfTag, 0..8)
            allowed.timeSync = TimeSync.FULL
            feedMackPages(allowed, sfTag, mackSfTag, 9..14)
            feedSubframeMack(allowed, prna, sfKeyFast, nmaHeaderOp, mackFastKey)

            assertEquals(1, allowed.optimizationStatistics.storedNavCandidatesOk)
            assertEquals(1, allowed.statistics.tagsOkAdkd0)
            assertTrue(allowed.status().satellites.first { it.svn == prnd }.cedAuthenticated)
        }

        // 7c) Pages received under TimeSync.NONE (even with out-of-range unverified GST before
        // stored.lastSubframe) must NOT prematurely prune valid stored candidates.
        run {
            val engine = OsnmaEngine(
                merkleRoot = null,
                storedKey = k0.toStored(),
                timeSync = TimeSync.NONE,
                storedNavData = exportedCed
            )
            // Unverified GST 60 s before sf0 would yield age = -60 s and wipe storedCandidates if
            // pruneStoredAtSessionStart ran under TimeSync.NONE.
            assertTrue(engine.feedPage(prnd, sf0.addSeconds(-60), buildDummyPage()))
            engine.timeSync = TimeSync.FULL
            assertTrue(engine.feedPage(prnd, sfTag.addSeconds(1), buildDummyPage()))
            feedSubframeMack(engine, prna, sfTag, nmaHeaderOp, mackSfTag)
            feedSubframeMack(engine, prna, sfKeyFast, nmaHeaderOp, mackFastKey)

            assertEquals(1, engine.optimizationStatistics.storedNavCandidatesOk)
            assertEquals(1, engine.statistics.tagsOkAdkd0)
            assertTrue(engine.status().satellites.first { it.svn == prnd }.cedAuthenticated)
            assertTrue(prnd in parseExportedNavData(engine.exportNavData()))
        }
    }

    @Test
    fun dynamicTimeSyncDowngrade_fullToSlowMacOnly_enforcesSlowMacBoundary() {
        val sf0 = Gst(1400, 0)
        val sfTag = Gst(1400, 30)
        val sfKeyFast = Gst(1400, 60)
        val sfKeySlow = Gst(1400, 360)
        val nmaHeaderOp = ((NmaStatus.OPERATIONAL.ordinal shl 6) or (1 shl 4) or
            (Cpks.NOMINAL.ordinal shl 1)).toByte()
        val chain = TeslaChain(
            chainId = 1,
            hashFunction = HashFunction.SHA_256,
            macFunction = MacFunction.HMAC_SHA_256,
            keySizeBytes = 16,
            tagSizeBits = 40,
            macLookupTable = 34,
            alpha = 0x112233445566L
        )
        val kSlow = TeslaKey(Bits.fromHex("0123456789ABCDEF1020304050607080"), chain, sfKeySlow)
        val kFast = kSlow.derive(10)
        val k0 = kFast.derive(2)

        val prna = 5
        val prnd = 6
        val store = NavDataStore()
        buildCedWords(iod = 55, seed = 0x30).forEach { store.feed(prnd, sf0, it) }
        val exportedCed = store.exportNavData(sf0)
        val cedBits = store.cedAndStatus(prnd, sf0)!!.bits

        val mackSfTag = ByteArray(SubframeLayout.MACK_BYTES)
        val step = chain.tagSizeBits + 16
        populateValidMaclt34TagInfos(mackSfTag, chain, prna, sfTag, unusedCrossSvn = 30)
        writeTag(mackSfTag, 2, step, chain.tagSizeBits, prnd, prna, 0, 2, sfTag, kFast, cedBits)
        writeTag(mackSfTag, 5, step, chain.tagSizeBits, prnd, prna, 12, 2, sfTag, kSlow, cedBits)
        writeMacseq(mackSfTag, chain, prna, sfTag, kFast)
        fun runDowngrade(startOffsetSeconds: Long): OsnmaEngine {
            val engine = OsnmaEngine(
                merkleRoot = null,
                storedKey = k0.toStored(),
                timeSync = TimeSync.FULL,
                storedNavData = exportedCed
            )
            assertTrue(
                engine.feedPage(prnd, sfTag.addSeconds(startOffsetSeconds), buildDummyPage())
            )
            engine.timeSync = TimeSync.SLOW_MAC_ONLY
            feedSubframeMack(engine, prna, sfTag, nmaHeaderOp, mackSfTag)
            feedKeyPages(engine, prna, sfKeyFast, chain, kFast)
            feedKeyPages(engine, prna, sfKeySlow, chain, kSlow)
            engine.flushSubframe()
            return engine
        }

        // Start at sfTag + 19 under FULL, downgrade to SLOW_MAC_ONLY:
        // ADKD 0 skipped, ADKD 12 verified (19 < 21).
        val allowed = runDowngrade(19L)
        assertEquals(0, allowed.statistics.tagsOkAdkd0)
        assertEquals(1, allowed.statistics.tagsOkAdkd12)
        assertEquals(1, allowed.optimizationStatistics.storedNavCandidatesOk)
        assertTrue(allowed.status().satellites.first { it.svn == prnd }.cedAuthenticated)

        // Start at sfTag + 21 under FULL (would allow ADKD 12 under FULL since 21 < 321), then
        // downgrade to SLOW_MAC_ONLY: now enforces slowMargin (21 < 21 is false -> 0 trials).
        val blocked = runDowngrade(21L)
        assertEquals(0, blocked.statistics.tagsOkAdkd0)
        assertEquals(0, blocked.statistics.tagsOkAdkd12)
        assertEquals(0, blocked.optimizationStatistics.storedNavCandidatesOk)
        assertEquals(0, blocked.optimizationStatistics.storedNavCandidatesRejected)
        assertTrue(blocked.status().authenticatedSatellites.isEmpty())
    }

    @Test
    fun captureLiveCompleteCed_refusesStaleStitchingAndStampsOldestWordSubframe() {
        val sf0 = Gst(1400, 3600)
        val words = buildCedWords(iod = 77, seed = 0x18)

        // Multi-hour unpruned WT 1..4 + fresh WT 5 (5 hours later) must NOT assemble or bypass 4 h
        val stalePrefixStore = NavDataStore()
        for (i in 0 until 4) stalePrefixStore.feed(7, sf0, words[i])
        val sfFiveHoursLater = sf0.addSeconds(5 * 3600L)
        stalePrefixStore.feed(7, sfFiveHoursLater, words[4])
        assertEquals("", stalePrefixStore.exportNavData(sfFiveHoursLater))
        assertEquals("", stalePrefixStore.exportNavData(null))

        // Stale WT 5 beyond depthSubframes (31 subframes older) must NOT stitch onto fresh WT 1..4
        val staleWt5Store = NavDataStore()
        staleWt5Store.feed(7, sf0, words[4])
        val sfBeyondDepth = sf0.addSubframes(31)
        for (i in 0 until 4) staleWt5Store.feed(7, sfBeyondDepth, words[i])
        assertEquals("", staleWt5Store.exportNavData(sfBeyondDepth))
        assertEquals("", staleWt5Store.exportNavData(null))

        // Exact depthSubframes boundary (30 subframes): allowed, stamped with minSf = sf0
        val boundaryStore = NavDataStore()
        for (i in 0 until 4) boundaryStore.feed(7, sf0, words[i])
        val sfAtDepth = sf0.addSubframes(30)
        boundaryStore.feed(7, sfAtDepth, words[4])
        val boundaryExport = parseExportedNavData(boundaryStore.exportNavData(sfAtDepth))
        assertEquals(sf0, boundaryExport[7]?.lastSubframe)

        // Multi-subframe valid WT 1..5 stamps oldest constituent word subframe (minSf)
        val multiSfStore = NavDataStore()
        val sf10 = Gst(1400, 300)
        val sf11 = Gst(1400, 330)
        val sf12 = Gst(1400, 360)
        val sf13 = Gst(1400, 390)
        multiSfStore.feed(8, sf10, words[0])
        multiSfStore.feed(8, sf10, words[1])
        multiSfStore.feed(8, sf11, words[2])
        multiSfStore.feed(8, sf11, words[3])
        multiSfStore.feed(8, sf12, words[4])
        assertEquals(sf10, parseExportedNavData(multiSfStore.exportNavData(sf12))[8]?.lastSubframe)

        // Refreshing WT 1..2 at sf13 advances minSf to sf11
        multiSfStore.feed(8, sf13, words[0])
        multiSfStore.feed(8, sf13, words[1])
        assertEquals(sf11, parseExportedNavData(multiSfStore.exportNavData(sf13))[8]?.lastSubframe)
    }

    @Test
    fun contradictingLiveWords_invalidateLiveCompleteCedSoSupersededIodIsNotExported() {
        val sf1 = Gst(1400, 30)
        val sf2 = Gst(1400, 60)
        val oldWords = buildCedWords(iod = 10, seed = 0x10)
        val newWords = buildCedWords(iod = 11, seed = 0x20)

        // Each contradicting live WT 1..4 immediately clears liveCompleteCed
        for (wt in 1..4) {
            val store = NavDataStore()
            oldWords.forEach { store.feed(9, sf1, it) }
            assertEquals(10, parseExportedNavData(store.exportNavData(sf1))[9]?.iod)

            store.feed(9, sf2, newWords[wt - 1])
            assertEquals(
                "WT $wt with new IOD must invalidate superseded liveCompleteCed",
                "",
                store.exportNavData(sf2)
            )

            // Completing the new IOD re-populates liveCompleteCed with IOD 11
            newWords.forEach { store.feed(9, sf2, it) }
            val updated = parseExportedNavData(store.exportNavData(sf2))[9]
            assertNotNull(updated)
            assertEquals(11, updated!!.iod)
            assertEquals(sf2, updated.lastSubframe)
        }

        // Contradicting live WT 5 (bit flipped in [6..73)) within depthSubframes updates the block;
        // beyond depthSubframes it clears liveCompleteCed without stitching old WT 1..4.
        val flippedWt5 = oldWords[4].copyOf().also { Bits.set(it, 40, 1 - Bits.get(it, 40)) }
        run {
            val store = NavDataStore()
            oldWords.forEach { store.feed(9, sf1, it) }
            val beforeBits = parseExportedNavData(store.exportNavData(sf1))[9]!!.bits
            store.feed(9, sf2, flippedWt5)
            val afterEntry = parseExportedNavData(store.exportNavData(sf2))[9]
            assertNotNull(afterEntry)
            assertFalse(beforeBits.contentEquals(afterEntry!!.bits))
            assertEquals(sf1, afterEntry.lastSubframe)
        }
        run {
            val store = NavDataStore()
            oldWords.forEach { store.feed(9, sf1, it) }
            val sfLater = sf1.addSubframes(31)
            store.feed(9, sfLater, flippedWt5)
            assertEquals("", store.exportNavData(sfLater))
        }

        // Live WT 5 differing only in WN/TOW/spare bits (73..127) must NOT invalidate
        run {
            val store = NavDataStore()
            oldWords.forEach { store.feed(9, sf1, it) }
            val wt5TimeChanged = oldWords[4].copyOf().also {
                Bits.write(it, 73, 12, 1401L)
                Bits.write(it, 85, 20, 999L)
            }
            store.feed(9, sf2, wt5TimeChanged)
            assertEquals(10, parseExportedNavData(store.exportNavData(sf2))[9]?.iod)
        }
    }

    @Test
    fun midSubframeZeroGapRestart_handlesMatchAndIodChangeWithoutEvictingStoredCandidate() {
        val sf10 = Gst(1400, 300) // msg = 0; MACLT 34: slot 5 = F00E
        val sf11 = Gst(1400, 330) // msg = 1; MACLT 34: slot 2 = F00E
        val sf12 = Gst(1400, 360)
        val nmaHeaderOp = ((NmaStatus.OPERATIONAL.ordinal shl 6) or (1 shl 4) or
            (Cpks.NOMINAL.ordinal shl 1)).toByte()
        val chain = TeslaChain(
            chainId = 1,
            hashFunction = HashFunction.SHA_256,
            macFunction = MacFunction.HMAC_SHA_256,
            keySizeBytes = 16,
            tagSizeBits = 40,
            macLookupTable = 34,
            alpha = 0x5566778899AAL
        )
        val k12 = TeslaKey(Bits.fromHex("AABBCCDDEEFF00112233445566778899"), chain, sf12)
        val k11 = k12.previous()
        val k10 = k11.previous()
        val k9 = k10.previous()

        val prna1 = 5
        val prna2 = 7
        val prnd = 6
        val oldStore = NavDataStore()
        buildCedWords(iod = 19, seed = 0x10).forEach { oldStore.feed(prnd, sf10, it) }
        val oldCedBits = oldStore.cedAndStatus(prnd, sf10)!!.bits

        val newStore = NavDataStore()
        buildCedWords(iod = 20, seed = 0x60).forEach { newStore.feed(prnd, sf10, it) }
        val exportedAtSf10 = newStore.exportNavData(sf10)
        val newCedBits = newStore.cedAndStatus(prnd, sf10)!!.bits

        val step = chain.tagSizeBits + 16
        val mackSf12 = ByteArray(SubframeLayout.MACK_BYTES).also {
            Bits.copy(k12.data, 0, it, chain.keyOffsetBits, chain.keySizeBits)
        }

        // Case A: Ephemeris unchanged between sf9 and sf10 -> ageSeconds == -30 verifies on sf10
        run {
            val mackSf10Match = ByteArray(SubframeLayout.MACK_BYTES)
            populateValidMaclt34TagInfos(mackSf10Match, chain, prna1, sf10, unusedCrossSvn = 30)
            writeTag(
                mackSf10Match, 5, step, chain.tagSizeBits,
                prnd, prna1, 0, 2, sf10, k11, newCedBits
            )
            writeMacseq(mackSf10Match, chain, prna1, sf10, k11)
            Bits.copy(k10.data, 0, mackSf10Match, chain.keyOffsetBits, chain.keySizeBits)
            val mackSf11Key = ByteArray(SubframeLayout.MACK_BYTES).also {
                Bits.copy(k11.data, 0, it, chain.keyOffsetBits, chain.keySizeBits)
            }

            val engine = OsnmaEngine(
                merkleRoot = null,
                storedKey = k9.toStored(),
                storedNavData = exportedAtSf10
            )
            assertTrue(engine.feedPage(prnd, sf10.addSeconds(1), buildDummyPage()))
            feedSubframeMack(engine, prna1, sf10, nmaHeaderOp, mackSf10Match)
            feedSubframeMack(engine, prna1, sf11, nmaHeaderOp, mackSf11Key)
            engine.flushSubframe()

            assertEquals(1, engine.optimizationStatistics.storedNavCandidatesOk)
            assertEquals(0, engine.optimizationStatistics.storedNavCandidatesRejected)
            assertEquals(1, engine.statistics.tagsOkAdkd0)
            assertEquals(0, engine.statistics.tagsFailed)
            val sat = engine.status().satellites.first { it.svn == prnd }
            assertEquals(sf10, sat.cedAuthGst)
            assertTrue(sat.cedAuthenticated)
            assertTrue(engine.hasStoredCedAuth(prnd))
        }

        // Case B: Ephemeris changed at sf10 (sf9 had oldCedBits, sf10 has newCedBits):
        // Two tags on sf10 mismatch -> only 1 trial (second suppressed via wasCandidateRejected),
        // stored candidate is NOT evicted, and sf11 tag authenticates it cleanly.
        run {
            val mackSf10A = ByteArray(SubframeLayout.MACK_BYTES)
            populateValidMaclt34TagInfos(mackSf10A, chain, prna1, sf10, unusedCrossSvn = 30)
            writeTag(
                mackSf10A, 5, step, chain.tagSizeBits,
                prnd, prna1, 0, 2, sf10, k11, oldCedBits
            )
            writeMacseq(mackSf10A, chain, prna1, sf10, k11)
            Bits.copy(k10.data, 0, mackSf10A, chain.keyOffsetBits, chain.keySizeBits)

            val mackSf10B = ByteArray(SubframeLayout.MACK_BYTES)
            populateValidMaclt34TagInfos(mackSf10B, chain, prna2, sf10, unusedCrossSvn = 30)
            writeTag(
                mackSf10B, 5, step, chain.tagSizeBits,
                prnd, prna2, 0, 2, sf10, k11, oldCedBits
            )
            writeMacseq(mackSf10B, chain, prna2, sf10, k11)
            Bits.copy(k10.data, 0, mackSf10B, chain.keyOffsetBits, chain.keySizeBits)

            val mackSf11 = ByteArray(SubframeLayout.MACK_BYTES)
            populateValidMaclt34TagInfos(mackSf11, chain, prna1, sf11, unusedCrossSvn = 30)
            writeTag(
                mackSf11, 2, step, chain.tagSizeBits,
                prnd, prna1, 0, 2, sf11, k12, newCedBits
            )
            writeMacseq(mackSf11, chain, prna1, sf11, k12)
            Bits.copy(k11.data, 0, mackSf11, chain.keyOffsetBits, chain.keySizeBits)

            val engine = OsnmaEngine(
                merkleRoot = null,
                storedKey = k9.toStored(),
                storedNavData = exportedAtSf10
            )
            assertTrue(engine.feedPage(prnd, sf10.addSeconds(1), buildDummyPage()))
            feedSubframeMack(engine, prna1, sf10, nmaHeaderOp, mackSf10A)
            feedSubframeMack(engine, prna2, sf10, nmaHeaderOp, mackSf10B)
            feedSubframeMack(engine, prna1, sf11, nmaHeaderOp, mackSf11)

            // After sf11 delivers k11: sf10 rejected once (prna2 suppressed), candidate preserved
            assertEquals(0, engine.optimizationStatistics.storedNavCandidatesOk)
            assertEquals(1, engine.optimizationStatistics.storedNavCandidatesRejected)
            assertEquals(0, engine.statistics.tagsFailed)
            assertTrue(prnd in parseExportedNavData(engine.exportNavData()))

            // sf12 delivers k12: sf11 tag authenticates stored newCedBits
            feedSubframeMack(engine, prna1, sf12, nmaHeaderOp, mackSf12)
            engine.flushSubframe()

            assertEquals(1, engine.optimizationStatistics.storedNavCandidatesOk)
            assertEquals(1, engine.optimizationStatistics.storedNavCandidatesRejected)
            assertEquals(1, engine.statistics.tagsOkAdkd0)
            assertEquals(0, engine.statistics.tagsFailed)
            val sat = engine.status().satellites.first { it.svn == prnd }
            assertEquals(sf11, sat.cedAuthGst)
            assertTrue(sat.cedAuthenticated)
            assertTrue(engine.hasStoredCedAuth(prnd))
        }
    }

    @Test
    fun effectiveSubframe_extendsFourHourWindowAfterVerificationAndProtectsAgainstOlderRejection() {
        val nmaHeaderOp = ((NmaStatus.OPERATIONAL.ordinal shl 6) or (1 shl 4) or
            (Cpks.NOMINAL.ordinal shl 1)).toByte()
        val chain = TeslaChain(
            chainId = 1,
            hashFunction = HashFunction.SHA_256,
            macFunction = MacFunction.HMAC_SHA_256,
            keySizeBytes = 16,
            tagSizeBits = 40,
            macLookupTable = 34,
            alpha = 0x66778899AABBL
        )
        val prna = 5
        val prnd = 6
        val step = chain.tagSizeBits + 16

        // Part 1: Verification at exact 4 h (14,400 s) refreshes effectiveSubframe so a tag at
        // 4 h + 30 s (14,430 s from initial lastSubframe) still verifies and exports consistently.
        run {
            val sf0 = Gst(1400, 18000)
            val sf4h = sf0.addSeconds(NavDataStore.MAX_STORED_AGE_SECONDS) // tow = 32400 (msg 0)
            val sfTag1 = sf4h.addSubframes(1) // msg 1, gstNav = sf4h (age 14,400 s)
            val sfTag2 = sf4h.addSubframes(2) // msg 0, gstNav = sf4h + 30 s (age 14,430 s from sf0)
            val sfKey3 = sf4h.addSubframes(3)

            val refStore = NavDataStore()
            buildCedWords(iod = 88, seed = 0x45).forEach { refStore.feed(prnd, sf0, it) }
            val exported = refStore.exportNavData(sf0)
            val cedBits = refStore.cedAndStatus(prnd, sf0)!!.bits

            val k3 = TeslaKey(Bits.fromHex("11223344556677889900AABBCCDDEEFF"), chain, sfKey3)
            val k2 = k3.previous()
            val kStart = k2.derive(2)

            val mack1 = ByteArray(SubframeLayout.MACK_BYTES)
            populateValidMaclt34TagInfos(mack1, chain, prna, sfTag1, unusedCrossSvn = 30)
            writeTag(mack1, 2, step, chain.tagSizeBits, prnd, prna, 0, 2, sfTag1, k2, cedBits)
            writeMacseq(mack1, chain, prna, sfTag1, k2)

            val mack2 = ByteArray(SubframeLayout.MACK_BYTES)
            populateValidMaclt34TagInfos(mack2, chain, prna, sfTag2, unusedCrossSvn = 30)
            writeTag(mack2, 5, step, chain.tagSizeBits, prnd, prna, 0, 2, sfTag2, k3, cedBits)
            writeMacseq(mack2, chain, prna, sfTag2, k3)
            Bits.copy(k2.data, 0, mack2, chain.keyOffsetBits, chain.keySizeBits)

            val mack3 = ByteArray(SubframeLayout.MACK_BYTES).also {
                Bits.copy(k3.data, 0, it, chain.keyOffsetBits, chain.keySizeBits)
            }

            val engine = OsnmaEngine(
                merkleRoot = null,
                storedKey = kStart.toStored(),
                storedNavData = exported
            )
            assertTrue(engine.feedPage(prnd, sf4h.addSeconds(1), buildDummyPage()))
            feedSubframeMack(engine, prna, sfTag1, nmaHeaderOp, mack1)
            feedSubframeMack(engine, prna, sfTag2, nmaHeaderOp, mack2)
            feedSubframeMack(engine, prna, sfKey3, nmaHeaderOp, mack3)
            engine.flushSubframe()

            assertEquals(2, engine.optimizationStatistics.storedNavCandidatesOk)
            assertEquals(0, engine.optimizationStatistics.storedNavCandidatesRejected)
            assertEquals(2, engine.statistics.tagsOkAdkd0)
            val sat = engine.status().satellites.first { it.svn == prnd }
            assertEquals(80, sat.cedAuthBits)
            assertTrue(sat.cedCurrent)
            assertTrue(sat.cedAuthenticated)
            assertEquals(
                sf4h.addSubframes(1),
                parseExportedNavData(engine.exportNavData())[prnd]?.lastSubframe
            )
        }

        // Part 2a: Unit check on NavDataStore.rejectStoredCandidate with effectiveSubframe
        run {
            val sf0 = Gst(1400, 0)
            val sf5 = Gst(1400, 150)
            val sf10 = Gst(1400, 300)
            val sf11 = Gst(1400, 330)
            val sf12 = Gst(1400, 360)

            val ref = NavDataStore()
            buildCedWords(iod = 31, seed = 0x12).forEach { ref.feed(prnd, sf0, it) }
            val store = NavDataStore()
            store.importStoredNavData(ref.exportNavData(sf0))
            val cand = store.storedCandidate(prnd)!!
            store.markStoredVerified(prnd, cand, sf10)
            assertEquals(sf10, cand.effectiveSubframe)

            // Rejections at gstTag < effectiveSubframe and gstTag == effectiveSubframe do not evict
            store.rejectStoredCandidate(prnd, cand, sf5)
            assertTrue(store.storedCandidate(prnd) === cand)
            store.rejectStoredCandidate(prnd, cand, sf10)
            assertTrue(store.storedCandidate(prnd) === cand)
            assertTrue(store.wasCandidateRejected(prnd, cand.bits, sf10))
            assertFalse(store.wasCandidateRejected(prnd, cand.bits, sf11))

            // Rejection at gstTag > effectiveSubframe marks stale and evicts
            store.rejectStoredCandidate(prnd, cand, sf11)
            assertNull(store.storedCandidate(prnd))
            assertTrue(store.wasCandidateRejected(prnd, cand.bits, sf12))
        }

        // Part 2b: End-to-end Slow MAC race: fast tag at sf12 verifies stored candidate (updating
        // effectiveSubframe to sf11), then a delayed Slow MAC tag at sf11 (signing an older IOD
        // from sf10) arrives with k22 at sf22 and fails without evicting the verified candidate.
        run {
            val sf0 = Gst(1400, 0)
            val sf11 = Gst(1400, 330) // msg = 1; slot 5 = F12E Slow MAC (gstNav = sf10)
            val sf12 = Gst(1400, 360) // msg = 0; slot 5 = F00E Fast ADKD 0 (gstNav = sf11)
            val sf13 = Gst(1400, 390) // carries k13
            val sf22 = Gst(1400, 660) // sf11 + 330 s: carries k22 (msg = 0; slot 5 = F00E)
            val sf23 = Gst(1400, 690) // carries k23

            val oldStore = NavDataStore()
            buildCedWords(iod = 40, seed = 0x10).forEach { oldStore.feed(prnd, sf0, it) }
            val oldCedBits = oldStore.cedAndStatus(prnd, sf0)!!.bits

            val newStore = NavDataStore()
            buildCedWords(iod = 41, seed = 0x70).forEach { newStore.feed(prnd, sf0, it) }
            val exportedNew = newStore.exportNavData(sf0)
            val newCedBits = newStore.cedAndStatus(prnd, sf0)!!.bits

            val k23 = TeslaKey(Bits.fromHex("0F1E2D3C4B5A69788796A5B4C3D2E1F0"), chain, sf23)
            val k22 = k23.previous()
            val k13 = k22.derive(9)
            val k12 = k13.previous()
            val kStart = k12.derive(2)

            val mackSf11 = ByteArray(SubframeLayout.MACK_BYTES)
            populateValidMaclt34TagInfos(mackSf11, chain, prna, sf11, unusedCrossSvn = 30)
            writeTag(mackSf11, 5, step, chain.tagSizeBits, prnd, prna, 12, 2, sf11, k22, oldCedBits)
            writeMacseq(mackSf11, chain, prna, sf11, k12)

            val mackSf12 = ByteArray(SubframeLayout.MACK_BYTES)
            populateValidMaclt34TagInfos(mackSf12, chain, prna, sf12, unusedCrossSvn = 30)
            writeTag(mackSf12, 5, step, chain.tagSizeBits, prnd, prna, 0, 2, sf12, k13, newCedBits)
            writeMacseq(mackSf12, chain, prna, sf12, k13)

            val mackSf22 = ByteArray(SubframeLayout.MACK_BYTES)
            populateValidMaclt34TagInfos(mackSf22, chain, prna, sf22, unusedCrossSvn = 30)
            writeTag(mackSf22, 5, step, chain.tagSizeBits, prnd, prna, 0, 2, sf22, k23, newCedBits)
            writeMacseq(mackSf22, chain, prna, sf22, k23)
            Bits.copy(k22.data, 0, mackSf22, chain.keyOffsetBits, chain.keySizeBits)

            val engine = OsnmaEngine(
                merkleRoot = null,
                storedKey = kStart.toStored(),
                storedNavData = exportedNew
            )
            assertTrue(engine.feedPage(prnd, sf11.addSeconds(1), buildDummyPage()))
            feedSubframeMack(engine, prna, sf11, nmaHeaderOp, mackSf11)
            feedSubframeMack(engine, prna, sf12, nmaHeaderOp, mackSf12)
            feedKeyPages(engine, prna, sf13, chain, k13)
            assertEquals(1, engine.optimizationStatistics.storedNavCandidatesOk)
            assertTrue(engine.status().satellites.first { it.svn == prnd }.cedAuthenticated)

            // Deliver k22: sf11 Slow MAC tag mismatches oldCedBits vs stored newCedBits,
            // but gstTag (sf11) == effectiveSubframe (sf11) so candidate is NOT evicted.
            feedSubframeMack(engine, prna, sf22, nmaHeaderOp, mackSf22)
            assertEquals(1, engine.optimizationStatistics.storedNavCandidatesRejected)
            assertEquals(0, engine.statistics.tagsFailed)
            assertEquals(0, engine.statistics.mackFailed)
            assertTrue(engine.status().satellites.first { it.svn == prnd }.cedAuthenticated)
            assertTrue(prnd in parseExportedNavData(engine.exportNavData()))

            // Deliver k23: sf22 fast tag still authenticates stored candidate
            feedKeyPages(engine, prna, sf23, chain, k23)
            assertEquals(2, engine.optimizationStatistics.storedNavCandidatesOk)
            assertEquals(80, engine.status().satellites.first { it.svn == prnd }.cedAuthBits)
            assertEquals(0, engine.statistics.mackFailed)
        }
    }

    @Test
    fun navDataStore_outOfOrderFeed_preservesChronologicalOrderAndNewestConflictDetection() {
        val sf18 = Gst(1400, 540)
        val sf20 = Gst(1400, 600)
        val sf25 = Gst(1400, 750)
        val sf50 = Gst(1400, 1500)
        val sf19 = Gst(1400, 570) // 31 subframes before sf50 (> depthSubframes = 30)

        val iod10Words = buildCedWords(iod = 10, seed = 0x10)
        val iod11Words = buildCedWords(iod = 11, seed = 0x20)
        val iod20Words = buildCedWords(iod = 20, seed = 0x40)

        val ref10 = NavDataStore().also { s -> iod10Words.forEach { s.feed(7, sf18, it) } }
        val iod10Bits = ref10.cedAndStatus(7, sf18)!!.bits
        val ref20 = NavDataStore().also { s -> iod20Words.forEach { s.feed(7, sf20, it) } }
        val iod20Bits = ref20.cedAndStatus(7, sf20)!!.bits

        val store = NavDataStore()
        // Feed newer complete IOD 20 at sf20 first, then out-of-order repaired IOD 10 at sf18
        iod20Words.forEach { store.feed(7, sf20, it) }
        iod10Words.forEach { store.feed(7, sf18, it) }

        val atSf18 = store.cedAndStatus(7, sf18)
        val atSf20 = store.cedAndStatus(7, sf20)
        assertNotNull(atSf18)
        assertNotNull(atSf20)
        assertEquals(0, atSf18!!.maxAge)
        assertEquals(0, atSf20!!.maxAge)
        assertTrue(iod10Bits.contentEquals(atSf18.bits))
        assertTrue(iod20Bits.contentEquals(atSf20.bits))

        // Older repaired words must NOT replace liveCompleteCed or mask contradicting newer words
        val exported = parseExportedNavData(store.exportNavData(sf20))[7]
        assertNotNull(exported)
        assertEquals(20, exported!!.iod)
        assertEquals(sf20, exported.lastSubframe)
        assertTrue(store.contradictsLiveCedWords(7, iod10Bits))
        assertFalse(store.contradictsLiveCedWords(7, iod20Bits))

        // In-place replacement of an existing older subframe entry
        store.feed(7, sf25, iod20Words[0])
        store.feed(7, sf18, iod11Words[0])
        assertEquals(11, Bits.readInt(store.cedAndStatus(7, sf18)!!.bits, 0, 10))
        assertEquals(20, Bits.readInt(store.cedAndStatus(7, sf20)!!.bits, 0, 10))

        // Out-of-order entry older than depthSubframes behind latest is ignored
        val pruneStore = NavDataStore()
        pruneStore.feed(8, sf50, iod20Words[0])
        pruneStore.feed(8, sf19, iod10Words[0]) // 31 subframes older -> ignored
        for (i in 1 until 5) pruneStore.feed(8, sf19, iod10Words[i])
        assertNull(pruneStore.cedAndStatus(8, sf19))
        // Exactly 30 subframes older (sf20) is accepted
        pruneStore.feed(8, sf20, iod10Words[0])
        for (i in 1 until 5) pruneStore.feed(8, sf20, iod10Words[i])
        assertNotNull(pruneStore.cedAndStatus(8, sf20))
    }

    @Test
    fun warmStartKrootConfirmation_doesNotDoubleTryStoredCandidatesOrInflateBits() {
        val pages = loadGscPages()
        val gscPubKey = TestVectors.publicKey1()
        val gscRoot = Bits.fromHex(TestVectors.MERKLE_ROOT_1)
        val gscKroots = listOf(captureGscBuiltInKroot())

        val splitTotal = pages.first().gst.totalSeconds + 120L
        val s1Pages = pages.filter { it.gst.totalSeconds < splitTotal }
        val s2Pages = pages.filter { it.gst.totalSeconds >= splitTotal }
        val capture = runSession1(s1Pages, gscRoot, listOf(gscPubKey), gscKroots)
        val targetSvn = findCrossAuthTargetInFirstSubframe(
            s2Pages, gscRoot, listOf(gscPubKey), capture.storedKey, gscKroots,
            capture.exportedNavData
        )
        val singleValid = singleEntryExport(capture.exportedNavData, targetSvn)
        val singleCorrupt = singleEntryExport(flipCedBit(capture.exportedNavData, 300), targetSvn)

        fun maskLiveNavWords(page: InavPage): InavPage =
            if (page.wordType in 1..6 || page.wordType == 10) replaceWordWithWt16(page) else page

        fun feedUntilPendingKrootAndTrial(engine: OsnmaEngine, isPending: () -> Boolean) {
            var stopAfterSf: Gst? = null
            for (p in s2Pages) {
                val sf = p.gst.subframe()
                if (stopAfterSf != null && sf > stopAfterSf) break
                engine.feedPage(p.svn, p.gst, maskLiveNavWords(p.page))
                val opt = engine.optimizationStatistics
                val tried = opt.storedNavCandidatesOk > 0 || opt.storedNavCandidatesRejected > 0
                if (stopAfterSf == null && isPending() && tried) {
                    stopAfterSf = sf
                }
            }
        }

        // Valid stored candidate: warmStart verifies tags while KROOT waits for public key;
        // adding public key confirms KROOT and runs retryRecentTeslaKeys without double-counting
        // storedNavCandidatesOk, tagsOk, or cedAuthBits.
        run {
            var krootPending = false
            val engine = OsnmaEngine(
                merkleRoot = null,
                initialKeys = emptyList(),
                listener = object : OsnmaEngine.Listener {
                    override fun onEvent(event: OsnmaEvent) {
                        if ("waiting for public key" in event.message) krootPending = true
                    }
                },
                storedKey = capture.storedKey,
                storedNavData = singleValid
            )
            feedUntilPendingKrootAndTrial(engine) { krootPending }
            assertTrue("Expected pending DSM-KROOT before adding public key", krootPending)
            assertEquals(0, engine.statistics.krootVerified)
            assertTrue(engine.status().warmStart)

            val candOkBefore = engine.optimizationStatistics.storedNavCandidatesOk
            val candRejBefore = engine.optimizationStatistics.storedNavCandidatesRejected
            val tagsOkBefore = engine.statistics.tagsOk
            val teslaBefore = engine.statistics.teslaKeysVerified
            val satBefore = engine.status().satellites.first { it.svn == targetSvn }
            assertTrue("Expected stored candidates verified before KROOT", candOkBefore > 0)
            assertTrue(satBefore.cedAuthBits >= SatelliteAuthStatus.MIN_AUTH_BITS)

            // Trigger DSM-KROOT verification -> warmStart confirmation -> retryRecentTeslaKeys
            engine.addPublicKey(gscPubKey)

            assertEquals(1, engine.statistics.krootVerified)
            assertFalse(engine.status().warmStart)
            assertTrue(
                "Expected retryRecentTeslaKeys to re-verify recent keys",
                engine.statistics.teslaKeysVerified > teslaBefore
            )
            assertEquals(candOkBefore, engine.optimizationStatistics.storedNavCandidatesOk)
            assertEquals(candRejBefore, engine.optimizationStatistics.storedNavCandidatesRejected)
            assertEquals(tagsOkBefore, engine.statistics.tagsOk)
            val satAfter = engine.status().satellites.first { it.svn == targetSvn }
            assertEquals(satBefore.cedAuthBits, satAfter.cedAuthBits)
            assertEquals(satBefore.tagsOk, satAfter.tagsOk)
        }

        // Corrupted stored candidate: retryRecentTeslaKeys also does not double-reject
        run {
            var krootPending = false
            val engine = OsnmaEngine(
                merkleRoot = null,
                initialKeys = emptyList(),
                listener = object : OsnmaEngine.Listener {
                    override fun onEvent(event: OsnmaEvent) {
                        if ("waiting for public key" in event.message) krootPending = true
                    }
                },
                storedKey = capture.storedKey,
                storedNavData = singleCorrupt
            )
            feedUntilPendingKrootAndTrial(engine) { krootPending }
            assertTrue("Expected pending DSM-KROOT before adding public key", krootPending)
            val teslaBefore = engine.statistics.teslaKeysVerified
            assertEquals(0, engine.statistics.krootVerified)
            assertEquals(0, engine.optimizationStatistics.storedNavCandidatesOk)
            assertEquals(1, engine.optimizationStatistics.storedNavCandidatesRejected)

            engine.addPublicKey(gscPubKey)

            assertEquals(1, engine.statistics.krootVerified)
            assertTrue(
                "Expected retryRecentTeslaKeys to re-verify recent keys",
                engine.statistics.teslaKeysVerified > teslaBefore
            )
            assertEquals(0, engine.optimizationStatistics.storedNavCandidatesOk)
            assertEquals(1, engine.optimizationStatistics.storedNavCandidatesRejected)
            assertEquals(0, engine.statistics.tagsFailed)
        }
    }

    @Test
    fun protocolCoverage_tag0SelfAuth_nmaStatusFiltering_andSub40BitAccumulation() {
        val chain40 = TeslaChain(
            chainId = 1,
            hashFunction = HashFunction.SHA_256,
            macFunction = MacFunction.HMAC_SHA_256,
            keySizeBytes = 16,
            tagSizeBits = 40,
            macLookupTable = 34,
            alpha = 0x778899AABBCCL
        )
        val nmaHeaderOp = ((NmaStatus.OPERATIONAL.ordinal shl 6) or (1 shl 4) or
            (Cpks.NOMINAL.ordinal shl 1)).toByte()
        val nmaHeaderTest = ((NmaStatus.TEST.ordinal shl 6) or (1 shl 4) or
            (Cpks.NOMINAL.ordinal shl 1)).toByte()
        val nmaHeaderReserved = ((NmaStatus.RESERVED.ordinal shl 6) or (1 shl 4) or
            (Cpks.NOMINAL.ordinal shl 1)).toByte()
        val nmaHeaderDontUse = ((NmaStatus.DONT_USE.ordinal shl 6) or (1 shl 4) or
            (Cpks.NOMINAL.ordinal shl 1)).toByte()

        // 7d) Tag0 self-auth stored candidate verification (valid and corrupted)
        run {
            val sf0 = Gst(1400, 0)
            val sfTag = Gst(1400, 30)
            val sfKey = Gst(1400, 60)
            val prna = 5
            val kKey = TeslaKey(Bits.fromHex("2122232425262728292A2B2C2D2E2F30"), chain40, sfKey)
            val k0 = kKey.derive(2)

            val store = NavDataStore()
            buildCedWords(iod = 60, seed = 0x22).forEach { store.feed(prna, sf0, it) }
            val exported = store.exportNavData(sf0)
            val cedBits = store.cedAndStatus(prna, sf0)!!.bits

            val mackTag = ByteArray(SubframeLayout.MACK_BYTES)
            populateValidMaclt34TagInfos(mackTag, chain40, prna, sfTag, unusedCrossSvn = 30)
            writeTag0(mackTag, chain40.tagSizeBits, prna, cop = 2, sfTag, kKey, cedBits)
            writeMacseq(mackTag, chain40, prna, sfTag, kKey)
            val mackKey = ByteArray(SubframeLayout.MACK_BYTES).also {
                Bits.copy(kKey.data, 0, it, chain40.keyOffsetBits, chain40.keySizeBits)
            }

            val validEngine = OsnmaEngine(
                merkleRoot = null,
                storedKey = k0.toStored(),
                storedNavData = exported
            )
            feedSubframeMack(validEngine, prna, sfTag, nmaHeaderOp, mackTag)
            feedSubframeMack(validEngine, prna, sfKey, nmaHeaderOp, mackKey)

            assertEquals(1, validEngine.optimizationStatistics.storedNavCandidatesOk)
            assertEquals(0, validEngine.optimizationStatistics.storedNavCandidatesRejected)
            assertEquals(1, validEngine.statistics.tagsOkAdkd0)
            assertEquals(0, validEngine.statistics.tagsFailed)
            val sat = validEngine.status().satellites.first { it.svn == prna }
            assertEquals(40, sat.cedAuthBits)
            assertEquals(listOf(prna), sat.cedAuthenticatedBy)
            assertTrue(sat.cedAuthenticated)
            assertTrue(validEngine.hasStoredCedAuth(prna))
            assertFalse(validEngine.hasLiveCedAuth(prna))

            val corruptEngine = OsnmaEngine(
                merkleRoot = null,
                storedKey = k0.toStored(),
                storedNavData = flipCedBit(exported, 300)
            )
            feedSubframeMack(corruptEngine, prna, sfTag, nmaHeaderOp, mackTag)
            feedSubframeMack(corruptEngine, prna, sfKey, nmaHeaderOp, mackKey)

            assertEquals(0, corruptEngine.optimizationStatistics.storedNavCandidatesOk)
            assertEquals(1, corruptEngine.optimizationStatistics.storedNavCandidatesRejected)
            assertEquals(0, corruptEngine.statistics.tagsFailed)
            assertTrue(corruptEngine.status().authenticatedSatellites.isEmpty())
        }

        // 7e) NmaStatus.TEST vs RESERVED vs DONT_USE
        run {
            val krootStart = Gst(1400, 3600)
            val sfDsm = krootStart.addSubframes(-2) // 3540
            val sfTag = krootStart.addSubframes(1) // 3630 (msg = 1; slot 2 = F00E; gstNav = 3600)
            val sfKey = krootStart.addSubframes(2) // 3660
            val prna = 5
            val prnd = 6
            val step = chain40.tagSizeBits + 16

            val store = NavDataStore()
            buildCedWords(iod = 61, seed = 0x33).forEach { store.feed(prnd, sfDsm, it) }
            val exported = store.exportNavData(sfDsm)
            val cedBits = store.cedAndStatus(prnd, sfDsm)!!.bits

            val kKey = TeslaKey(Bits.fromHex("3132333435363738393A3B3C3D3E3F40"), chain40, sfKey)
            val kroot = kKey.derive(3) // 3570 = krootStart - 30
            val (pubKey, dsmKrootBytes) = buildSignedDsmKroot(
                pkid = 1,
                chain = chain40,
                krootStart = krootStart,
                krootBytes = kroot.data,
                nmaHeader = NmaHeader(nmaHeaderOp.toInt() and 0xFF)
            )

            fun runWithNmaStatus(status: NmaStatus, headerByte: Byte): OsnmaEngine {
                val mackTag = ByteArray(SubframeLayout.MACK_BYTES)
                populateValidMaclt34TagInfos(mackTag, chain40, prna, sfTag, unusedCrossSvn = 30)
                writeTag(
                    mackTag, 2, step, chain40.tagSizeBits,
                    prnd, prna, 0, 4, sfTag, kKey, cedBits, nmaStatus = status
                )
                writeMacseq(mackTag, chain40, prna, sfTag, kKey)
                val mackKey = ByteArray(SubframeLayout.MACK_BYTES).also {
                    Bits.copy(kKey.data, 0, it, chain40.keyOffsetBits, chain40.keySizeBits)
                }

                val engine = OsnmaEngine(
                    merkleRoot = null,
                    initialKeys = listOf(pubKey),
                    storedNavData = exported
                )
                assertTrue(engine.feedPage(prnd, sfDsm.addSeconds(1), buildDummyPage()))
                // Deliver verified DSM-KROOT at sfDsm so warmStart == false (even for DONT_USE)
                val nonZeroMack = byteArrayOf(0, 0, 0, 1)
                for (blockId in 0 until 8) {
                    val svn = blockId + 10
                    engine.feedPage(
                        svn,
                        sfDsm.addSeconds(1),
                        buildNominalPage(ByteArray(16), nmaHeaderOp, nonZeroMack)
                    )
                    val dsmHdr = ((1 shl 4) or blockId).toByte()
                    engine.feedPage(
                        svn,
                        sfDsm.addSeconds(3),
                        buildNominalPage(ByteArray(16), dsmHdr, nonZeroMack)
                    )
                    for (idx in 0 until 13) {
                        engine.feedPage(
                            svn,
                            sfDsm.addSeconds(5 + 2 * idx),
                            buildNominalPage(
                                ByteArray(16),
                                dsmKrootBytes[blockId * 13 + idx],
                                nonZeroMack
                            )
                        )
                    }
                }
                assertEquals(1, engine.statistics.krootVerified)
                assertFalse(engine.status().warmStart)

                feedSubframeMack(engine, prna, sfTag, headerByte, mackTag)
                feedSubframeMack(engine, prna, sfKey, headerByte, mackKey)
                engine.flushSubframe()
                return engine
            }

            // NmaStatus.TEST: authenticates and refreshes lastVerifiedNavGst to krootStart
            val testEngine = runWithNmaStatus(NmaStatus.TEST, nmaHeaderTest)
            assertEquals(1, testEngine.optimizationStatistics.storedNavCandidatesOk)
            assertEquals(0, testEngine.statistics.tagsFailed)
            assertEquals(0, testEngine.statistics.mackFailed)
            val testSat = testEngine.status().satellites.first { it.svn == prnd }
            assertEquals(40, testSat.cedAuthBits)
            assertTrue(testSat.cedAuthenticated)
            assertTrue(testEngine.hasStoredCedAuth(prnd))
            assertEquals(
                krootStart,
                parseExportedNavData(testEngine.exportNavData())[prnd]?.lastSubframe
            )

            // NmaStatus.RESERVED: MAC checks out, but does not count toward auth or refresh GST
            val reservedEngine = runWithNmaStatus(NmaStatus.RESERVED, nmaHeaderReserved)
            assertEquals(1, reservedEngine.optimizationStatistics.storedNavCandidatesOk)
            assertEquals(1, reservedEngine.statistics.tagsOkAdkd0)
            assertEquals(0, reservedEngine.statistics.tagsFailed)
            val reservedSat = reservedEngine.status().satellites.first { it.svn == prnd }
            assertEquals(0, reservedSat.cedAuthBits)
            assertFalse(reservedSat.cedAuthenticated)
            assertFalse(reservedEngine.hasStoredCedAuth(prnd))
            assertEquals(
                sfDsm,
                parseExportedNavData(reservedEngine.exportNavData())[prnd]?.lastSubframe
            )

            // NmaStatus.DONT_USE: MAC checks out, but does not count toward auth or refresh GST
            val dontUseEngine = runWithNmaStatus(NmaStatus.DONT_USE, nmaHeaderDontUse)
            assertEquals(1, dontUseEngine.optimizationStatistics.storedNavCandidatesOk)
            assertEquals(1, dontUseEngine.statistics.tagsOkAdkd0)
            assertEquals(0, dontUseEngine.statistics.tagsFailed)
            assertEquals(OsnmaStatus.Phase.DONT_USE, dontUseEngine.status().phase)
            assertTrue(dontUseEngine.status().marks().isEmpty())
            val dontUseSat = dontUseEngine.status().satellites.first { it.svn == prnd }
            assertEquals(0, dontUseSat.cedAuthBits)
            assertFalse(dontUseSat.cedAuthenticated)
            assertFalse(dontUseEngine.hasStoredCedAuth(prnd))
            assertEquals(
                sfDsm,
                parseExportedNavData(dontUseEngine.exportNavData())[prnd]?.lastSubframe
            )
        }

        // 7f) Sub-40-bit (20-bit tag, MACLT 28) stored+live and stored+stored accumulation
        run {
            val chain20 = TeslaChain(
                chainId = 1,
                hashFunction = HashFunction.SHA_256,
                macFunction = MacFunction.HMAC_SHA_256,
                keySizeBytes = 16,
                tagSizeBits = 20,
                macLookupTable = 28,
                alpha = 0x8899AABBCCDDL
            )
            val sf0 = Gst(1400, 0)
            val sf1 = Gst(1400, 30)
            val sf2 = Gst(1400, 60)
            val sf3 = Gst(1400, 90)
            val prna = 5
            val prnd = 6
            val step20 = chain20.tagSizeBits + 16

            val cedWords = buildCedWords(iod = 62, seed = 0x44)
            val store = NavDataStore()
            cedWords.forEach { store.feed(prnd, sf0, it) }
            val exported = store.exportNavData(sf0)
            val cedBits = store.cedAndStatus(prnd, sf0)!!.bits

            val k3 = TeslaKey(Bits.fromHex("4142434445464748494A4B4C4D4E4F50"), chain20, sf3)
            val k2 = k3.previous()
            val k0 = k2.derive(2)

            val mackSf1 = ByteArray(SubframeLayout.MACK_BYTES)
            populateValidMaclt28TagInfos(mackSf1, chain20, prna, sf1, unusedCrossSvn = 30)
            writeTag(mackSf1, 1, step20, 20, prnd, prna, 0, 2, sf1, k2, cedBits)
            writeMacseq(mackSf1, chain20, prna, sf1, k2)

            val mackSf2 = ByteArray(SubframeLayout.MACK_BYTES)
            populateValidMaclt28TagInfos(mackSf2, chain20, prna, sf2, unusedCrossSvn = 30)
            writeTag(mackSf2, 1, step20, 20, prnd, prna, 0, 2, sf2, k3, cedBits)
            writeMacseq(mackSf2, chain20, prna, sf2, k3)
            Bits.copy(k2.data, 0, mackSf2, chain20.keyOffsetBits, chain20.keySizeBits)

            val mackSf3 = ByteArray(SubframeLayout.MACK_BYTES).also {
                Bits.copy(k3.data, 0, it, chain20.keyOffsetBits, chain20.keySizeBits)
            }

            // Stored 20-bit tag (sf1) + matching live 20-bit tag (sf2) accumulate to 40 bits
            val mixedEngine = OsnmaEngine(
                merkleRoot = null,
                storedKey = k0.toStored(),
                storedNavData = exported
            )
            // Feed live WT 1..5 in sf1: sf1 tag (gstNav = sf0) uses stored; sf2 tag (gstNav = sf1)
            // uses live CED.
            for (i in cedWords.indices) {
                assertTrue(
                    mixedEngine.feedPage(
                        prnd,
                        sf1.addSeconds(1 + 2 * i),
                        buildNominalPage(cedWords[i])
                    )
                )
            }
            feedSubframeMack(mixedEngine, prna, sf1, nmaHeaderOp, mackSf1)
            feedSubframeMack(mixedEngine, prna, sf2, nmaHeaderOp, mackSf2)

            val midSat = mixedEngine.status().satellites.first { it.svn == prnd }
            assertEquals(1, mixedEngine.optimizationStatistics.storedNavCandidatesOk)
            assertEquals(20, midSat.cedAuthBits)
            assertTrue(midSat.cedCurrent)
            assertFalse(midSat.cedAuthenticated)
            assertTrue(mixedEngine.hasStoredCedAuth(prnd))
            assertFalse(mixedEngine.hasLiveCedAuth(prnd))
            assertEquals(OsnmaStatus.Phase.WAITING_FOR_TAGS, mixedEngine.status().phase)

            feedSubframeMack(mixedEngine, prna, sf3, nmaHeaderOp, mackSf3)
            val finalSat = mixedEngine.status().satellites.first { it.svn == prnd }
            assertEquals(1, mixedEngine.optimizationStatistics.storedNavCandidatesOk)
            assertEquals(2, mixedEngine.statistics.tagsOkAdkd0)
            assertEquals(0, mixedEngine.statistics.tagsFailed)
            assertEquals(40, finalSat.cedAuthBits)
            assertTrue(finalSat.cedAuthenticated)
            assertTrue(mixedEngine.hasStoredCedAuth(prnd))
            assertTrue(mixedEngine.hasLiveCedAuth(prnd))
            assertEquals(OsnmaStatus.Phase.AUTHENTICATING, mixedEngine.status().phase)

            // Two 20-bit stored-only tags (no live CED) also accumulate to 40 bits
            val storedOnlyEngine = OsnmaEngine(
                merkleRoot = null,
                storedKey = k0.toStored(),
                storedNavData = exported
            )
            assertTrue(storedOnlyEngine.feedPage(prnd, sf1.addSeconds(1), buildDummyPage()))
            feedSubframeMack(storedOnlyEngine, prna, sf1, nmaHeaderOp, mackSf1)
            feedSubframeMack(storedOnlyEngine, prna, sf2, nmaHeaderOp, mackSf2)
            val storedMid = storedOnlyEngine.status().satellites.first { it.svn == prnd }
            assertEquals(20, storedMid.cedAuthBits)
            assertFalse(storedMid.cedAuthenticated)

            feedSubframeMack(storedOnlyEngine, prna, sf3, nmaHeaderOp, mackSf3)
            val storedSat = storedOnlyEngine.status().satellites.first { it.svn == prnd }
            assertEquals(2, storedOnlyEngine.optimizationStatistics.storedNavCandidatesOk)
            assertEquals(40, storedSat.cedAuthBits)
            assertTrue(storedSat.cedAuthenticated)
            assertTrue(storedOnlyEngine.hasStoredCedAuth(prnd))
            assertFalse(storedOnlyEngine.hasLiveCedAuth(prnd))
        }
    }

    // ------------------------------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------------------------------

    private fun loadGscPages(): List<ReplayPage> =
        TestVectors.configuration1().map { ReplayPage(it.svn, it.gst, it.page, timeCertain = true) }

    private fun loadLogPages(resource: String): List<ReplayPage> {
        val messages = NavLogReplay.messages(resource)
        val arrival = NavLogReplay.arrivalTimes(messages)
        val detector = InavLayoutDetector()
        val assembler = InavPageAssembler()
        val tracker = InavTimeTracker()
        val out = ArrayList<ReplayPage>(messages.size)
        messages.forEachIndexed { i, m ->
            val page = detector.read(m.data, m.submessageId) ?: return@forEachIndexed
            val assembled = assembler.assemble(m.svid, page, arrival[i]) ?: return@forEachIndexed
            if (!assembled.page.crcOk) return@forEachIndexed
            val gst = tracker.gstFor(m.svid, assembled.page, assembled.arrivalMillis, m.messageId)
                ?: return@forEachIndexed
            out.add(ReplayPage(m.svid, gst, assembled.page, timeCertain = tracker.lastTimeCertain))
        }
        return out
    }

    private fun captureGscBuiltInKroot(): BuiltInKroot {
        var captured: BuiltInKroot? = null
        val engine = OsnmaEngine(
            Bits.fromHex(TestVectors.MERKLE_ROOT_1),
            listOf(TestVectors.publicKey1()),
            object : OsnmaEngine.Listener {
                override fun onKrootVerified(kroot: BuiltInKroot) {
                    captured = kroot
                }
            }
        )
        for (p in TestVectors.configuration1()) {
            engine.feedPage(p.svn, p.gst, p.page)
            if (captured != null) break
        }
        return requireNotNull(captured) { "Expected DSM-KROOT in configuration1" }
    }

    /** Finds a satellite that receives >= 40 cross-auth bits in the first subframe of [s2Pages] */
    private fun findCrossAuthTargetInFirstSubframe(
        s2Pages: List<ReplayPage>,
        merkleRoot: ByteArray,
        publicKeys: List<OsnmaPublicKey>,
        storedKey: StoredTeslaKey?,
        builtInKroots: List<BuiltInKroot>,
        exportedNavData: String
    ): Int {
        val s2FirstSf = s2Pages.first().gst.subframe()
        val twoSfEnd = s2FirstSf.addSubframes(2).totalSeconds
        val probe = OsnmaEngine(
            merkleRoot = merkleRoot,
            initialKeys = publicKeys,
            storedKey = storedKey,
            builtInKroots = builtInKroots,
            storedNavData = exportedNavData
        )
        for (p in s2Pages) {
            if (p.gst.totalSeconds >= twoSfEnd) break
            probe.feedPage(p.svn, p.gst, p.page)
        }
        val exportedSvns = parseExportedNavData(exportedNavData).keys
        val target = probe.status().satellites.firstOrNull { sat ->
            sat.svn in exportedSvns &&
                sat.cedAuthBits >= SatelliteAuthStatus.MIN_AUTH_BITS &&
                sat.cedAuthenticatedBy.any { it != sat.svn }
        }
        return requireNotNull(target) {
            "Expected a cross-authenticated satellite in first subframe"
        }.svn
    }

    private fun parseExportedNavData(exported: String): Map<Int, StoredCed> {
        if (exported.isBlank()) return emptyMap()
        val result = LinkedHashMap<Int, StoredCed>()
        for (part in exported.split(';')) {
            if (part.isBlank()) continue
            val fields = part.split(':')
            val header = fields[0]
            val svn = header.substringBefore('@').toInt()
            val gstParts = header.substringAfter('@').split('.')
            val sf = Gst(gstParts[0].toInt(), gstParts[1].toInt())
            val iod = fields[1].toInt()
            val bits = Bits.fromHex(fields[2])
            result[svn] = StoredCed(svn, sf, iod, bits)
        }
        return result
    }

    private fun singleEntryExport(exported: String, svn: Int): String =
        exported.split(';').first { it.substringBefore('@').toInt() == svn }

    private fun flipCedBit(exported: String, bitIndex: Int): String =
        exported.split(';').joinToString(";") { part ->
            val fields = part.split(':')
            val bytes = Bits.fromHex(fields[2])
            Bits.set(bytes, bitIndex, 1 - Bits.get(bytes, bitIndex))
            "${fields[0]}:${fields[1]}:${Bits.toHex(bytes)}"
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

    private fun buildDummyPage(): InavPage {
        val word = ByteArray(16)
        Bits.write(word, 0, 6, 63L)
        return buildNominalPage(word)
    }

    private fun buildCedWords(iod: Int, seed: Int): List<ByteArray> =
        (1..5).map { wt ->
            ByteArray(16).also { w ->
                Bits.write(w, 0, 6, wt.toLong())
                if (wt in 1..4) {
                    Bits.write(w, 6, 10, iod.toLong())
                    for (b in 2 until 16) w[b] = ((seed + wt * 13 + b) and 0xFF).toByte()
                } else {
                    for (b in 1 until 9) w[b] = ((seed + 50 + b) and 0xFF).toByte()
                }
            }
        }

    private fun reconstructCedWords(cedBits: ByteArray): List<ByteArray> {
        val specs = listOf(
            Triple(1, 0, 120),
            Triple(2, 120, 120),
            Triple(3, 240, 122),
            Triple(4, 362, 120),
            Triple(5, 482, 67)
        )
        return specs.map { (wt, cedOffset, len) ->
            ByteArray(16).also { w ->
                Bits.write(w, 0, 6, wt.toLong())
                Bits.copy(cedBits, cedOffset, w, 6, len)
            }
        }
    }

    private fun writeTag(
        mack: ByteArray,
        slotIndex: Int,
        step: Int,
        tagSizeBits: Int,
        prnd: Int,
        prna: Int,
        adkdCode: Int,
        cop: Int,
        gstTag: Gst,
        key: TeslaKey,
        cedBits: ByteArray,
        nmaStatus: NmaStatus = NmaStatus.OPERATIONAL
    ) {
        val tagOffset = slotIndex * step
        val infoOffset = tagOffset + tagSizeBits
        Bits.write(mack, infoOffset, 8, prnd.toLong())
        Bits.write(mack, infoOffset + 8, 4, adkdCode.toLong())
        Bits.write(mack, infoOffset + 12, 4, cop.toLong())

        val input = BitWriter(96)
            .put(prnd.toLong(), 8)
            .put(prna.toLong(), 8)
            .put(gstTag.wn.toLong(), 12)
            .put(gstTag.tow.toLong(), 20)
            .put((slotIndex + 1).toLong(), 8)
            .put(nmaStatus.ordinal.toLong(), 2)
            .putBits(cedBits, 0, NavDataStore.CED_BITS)
            .toByteArray()
        val mac = OsnmaCrypto.hmacSha256(key.data, input)
        Bits.copy(mac, 0, mack, tagOffset, tagSizeBits)
    }

    private fun writeTag0(
        mack: ByteArray,
        tagSizeBits: Int,
        prna: Int,
        cop: Int,
        gstTag: Gst,
        key: TeslaKey,
        cedBits: ByteArray,
        nmaStatus: NmaStatus = NmaStatus.OPERATIONAL
    ) {
        Bits.write(mack, tagSizeBits + 12, 4, cop.toLong())
        val input = BitWriter(96)
            .put(prna.toLong(), 8)
            .put(gstTag.wn.toLong(), 12)
            .put(gstTag.tow.toLong(), 20)
            .put(1L, 8)
            .put(nmaStatus.ordinal.toLong(), 2)
            .putBits(cedBits, 0, NavDataStore.CED_BITS)
            .toByteArray()
        val mac = OsnmaCrypto.hmacSha256(key.data, input)
        Bits.copy(mac, 0, mack, 0, tagSizeBits)
    }

    private fun replaceWordWithWt16(page: InavPage): InavPage {
        val bits = page.toByteArray()
        // Replace the 128-bit I/NAV word with WT 16 (not in NavDataStore.STORED_TYPES, not WT 63)
        // while keeping the 40-bit OSNMA field intact so TESLA keys and MACKs assemble normally.
        val wt16 = ByteArray(16).also { Bits.write(it, 0, 6, 16L) }
        Bits.copy(wt16, 0, bits, 2, 112)
        Bits.copy(wt16, 112, bits, 116, 16)
        val crc = Crc24q.compute(bits, 0, InavPage.CRC_OFFSET)
        Bits.write(bits, InavPage.CRC_OFFSET, 24, crc.toLong())
        val replaced = InavPage.fromAndroid(bits)!!
        assertTrue(replaced.isNominal)
        assertTrue(replaced.crcOk)
        return replaced
    }

    private fun populateValidMaclt34TagInfos(
        mack: ByteArray,
        chain: TeslaChain,
        prna: Int,
        gstTag: Gst,
        unusedCrossSvn: Int
    ) {
        val step = chain.tagSizeBits + 16
        val msg = (gstTag.tow / 30) % 2
        // Tag0 COP = 1 (self-auth on prna; skipped cleanly when prna has no nav data)
        Bits.write(mack, chain.tagSizeBits + 12, 4, 1L)
        fun setInfo(slot: Int, prnd: Int, adkdCode: Int, cop: Int) {
            val infoOffset = slot * step + chain.tagSizeBits
            Bits.write(mack, infoOffset, 8, prnd.toLong())
            Bits.write(mack, infoOffset + 8, 4, adkdCode.toLong())
            Bits.write(mack, infoOffset + 12, 4, cop.toLong())
        }
        if (msg == 0) {
            // MACLT 34 msg 0: 1=FLX, 2=F04S, 3=FLX, 4=F12S, 5=F00E
            setInfo(1, unusedCrossSvn, 0, 1)
            setInfo(2, prna, 4, 1)
            setInfo(3, unusedCrossSvn, 0, 1)
            setInfo(4, prna, 12, 1)
            setInfo(5, unusedCrossSvn, 0, 1)
        } else {
            // MACLT 34 msg 1: 1=FLX, 2=F00E, 3=F12S, 4=F00E, 5=F12E
            setInfo(1, unusedCrossSvn, 0, 1)
            setInfo(2, unusedCrossSvn, 0, 1)
            setInfo(3, prna, 12, 1)
            setInfo(4, unusedCrossSvn, 0, 1)
            setInfo(5, unusedCrossSvn, 12, 1)
        }
    }

    private fun writeMacseq(
        mack: ByteArray,
        chain: TeslaChain,
        prna: Int,
        gstMack: Gst,
        macseqKey: TeslaKey
    ) {
        val msg = (gstMack.tow / 30) % 2
        val flex = MacLookupTable.flexIndices(chain.macLookupTable, msg)!!
        val step = chain.tagSizeBits + 16
        val w = BitWriter(64)
            .put(prna.toLong(), 8)
            .put(gstMack.wn.toLong(), 12)
            .put(gstMack.tow.toLong(), 20)
        for (idx in flex) {
            w.putBits(mack, idx * step + chain.tagSizeBits, 16)
        }
        val macseq = Bits.read(OsnmaCrypto.hmacSha256(macseqKey.data, w.toByteArray()), 0, 12)
        Bits.write(mack, chain.tagSizeBits, 12, macseq)
    }

    private fun feedSubframeMack(
        engine: OsnmaEngine,
        prna: Int,
        subframe: Gst,
        nmaHeader: Byte,
        mack: ByteArray
    ) {
        for (p in 0 until SubframeLayout.PAGES) {
            val hdr = if (p == 0) nmaHeader else 0x01
            val slice = mack.copyOfRange(p * 4, p * 4 + 4)
            engine.feedPage(
                prna,
                subframe.addSeconds(1 + 2 * p),
                buildNominalPage(ByteArray(16), hdr, slice)
            )
        }
    }

    private fun feedKeyPages(
        engine: OsnmaEngine,
        prna: Int,
        subframe: Gst,
        chain: TeslaChain,
        key: TeslaKey
    ) {
        val mack = ByteArray(SubframeLayout.MACK_BYTES).also {
            Bits.copy(key.data, 0, it, chain.keyOffsetBits, chain.keySizeBits)
        }
        for (p in chain.keyFirstPage..chain.keyLastPage) {
            engine.feedPage(
                prna,
                subframe.addSeconds(1 + 2 * p),
                buildNominalPage(ByteArray(16), 0x01, mack.copyOfRange(p * 4, p * 4 + 4))
            )
        }
    }

    private fun populateValidMaclt28TagInfos(
        mack: ByteArray,
        chain: TeslaChain,
        prna: Int,
        gstTag: Gst,
        unusedCrossSvn: Int
    ) {
        val step = chain.tagSizeBits + 16
        val msg = (gstTag.tow / 30) % 2
        Bits.write(mack, chain.tagSizeBits + 12, 4, 1L)
        fun setInfo(slot: Int, prnd: Int, adkdCode: Int, cop: Int) {
            val infoOffset = slot * step + chain.tagSizeBits
            Bits.write(mack, infoOffset, 8, prnd.toLong())
            Bits.write(mack, infoOffset + 8, 4, adkdCode.toLong())
            Bits.write(mack, infoOffset + 12, 4, cop.toLong())
        }
        if (msg == 0) {
            // MACLT 28 msg 0 (slots 1..8): F00E, F00E, F00E, F00S, F00E, F00E, F12S, F00E
            setInfo(1, unusedCrossSvn, 0, 1)
            setInfo(2, unusedCrossSvn, 0, 1)
            setInfo(3, unusedCrossSvn, 0, 1)
            setInfo(4, prna, 0, 1)
            setInfo(5, unusedCrossSvn, 0, 1)
            setInfo(6, unusedCrossSvn, 0, 1)
            setInfo(7, prna, 12, 1)
            setInfo(8, unusedCrossSvn, 0, 1)
        } else {
            // MACLT 28 msg 1 (slots 1..8): F00E, F00E, F00S, F00E, F00E, F04S, F12S, F00E
            setInfo(1, unusedCrossSvn, 0, 1)
            setInfo(2, unusedCrossSvn, 0, 1)
            setInfo(3, prna, 0, 1)
            setInfo(4, unusedCrossSvn, 0, 1)
            setInfo(5, unusedCrossSvn, 0, 1)
            setInfo(6, prna, 4, 1)
            setInfo(7, prna, 12, 1)
            setInfo(8, unusedCrossSvn, 0, 1)
        }
    }

    private fun buildSignedDsmKroot(
        pkid: Int,
        chain: TeslaChain,
        krootStart: Gst,
        krootBytes: ByteArray,
        nmaHeader: NmaHeader
    ): Pair<OsnmaPublicKey, ByteArray> {
        require(krootStart.tow % 3600 == 0)
        require(chain.hashFunction == HashFunction.SHA_256)
        require(chain.macFunction == MacFunction.HMAC_SHA_256)
        require(chain.keySizeBytes == 16 && krootBytes.size == 16)
        require(chain.tagSizeBits == 40)

        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(OsnmaCrypto.Curve.P256.spec)
        val kp = kpg.generateKeyPair()
        val pubKey = requireNotNull(
            OsnmaPublicKey.fromPlatformKey(pkid, kp.public as ECPublicKey, KeySource.IMPORTED)
        )

        // nb = 2 -> 8 blocks (104 bytes): 13 header + 16 kroot + 64 P-256 sig + 11 padding
        val data = ByteArray(8 * DsmAssembler.BLOCK_BYTES)
        Bits.write(data, 0, 4, 2L)
        Bits.write(data, 4, 4, pkid.toLong())
        Bits.write(data, 8, 2, chain.chainId.toLong())
        Bits.write(data, 12, 2, 0L)
        Bits.write(data, 14, 2, 0L)
        Bits.write(data, 16, 4, 4L)
        Bits.write(data, 20, 4, 9L)
        Bits.write(data, 24, 8, chain.macLookupTable.toLong())
        Bits.write(data, 36, 12, krootStart.wn.toLong())
        Bits.write(data, 48, 8, (krootStart.tow / 3600).toLong())
        Bits.write(data, 56, 48, chain.alpha)
        System.arraycopy(krootBytes, 0, data, 13, 16)

        val signedMsg = DsmKroot(data).signedMessage(nmaHeader)
        val sig = Signature.getInstance(OsnmaCrypto.Curve.P256.signatureAlgorithm)
        sig.initSign(kp.private)
        sig.update(signedMsg)
        val rawSig = derToRawEcdsa(sig.sign(), OsnmaCrypto.Curve.P256.coordBytes)
        System.arraycopy(rawSig, 0, data, 29, 64)

        val filled = DsmKroot(data).withFilledPadding(nmaHeader)
        val dsm = DsmKroot(filled)
        assertTrue(dsm.paddingOk(nmaHeader))
        assertTrue(
            OsnmaCrypto.verifyEcdsa(
                OsnmaCrypto.Curve.P256,
                pubKey.key,
                dsm.signedMessage(nmaHeader),
                dsm.signature!!
            )
        )
        return pubKey to filled
    }

    private fun derToRawEcdsa(der: ByteArray, coordBytes: Int): ByteArray {
        var pos = 0
        assertEquals(0x30, der[pos++].toInt() and 0xFF)
        val seqLenByte = der[pos++].toInt() and 0xFF
        if ((seqLenByte and 0x80) != 0) pos += seqLenByte and 0x7F
        val out = ByteArray(2 * coordBytes)
        for (part in 0 until 2) {
            assertEquals(0x02, der[pos++].toInt() and 0xFF)
            val len = der[pos++].toInt() and 0xFF
            val value = der.copyOfRange(pos, pos + len)
            pos += len
            val trimmed = if (value.size > coordBytes) {
                value.copyOfRange(value.size - coordBytes, value.size)
            } else {
                value
            }
            System.arraycopy(
                trimmed,
                0,
                out,
                part * coordBytes + (coordBytes - trimmed.size),
                trimmed.size
            )
        }
        return out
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
}
