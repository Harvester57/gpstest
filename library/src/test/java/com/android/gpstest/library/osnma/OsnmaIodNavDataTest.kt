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

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Tests IOD-grouped [NavDataStore] assembly and Receiver-Guidelines-compliant forward IOD linking
 * at standard T_S = 30 s, plus before/after replay benchmarks against [OsnmaConfig.BASELINE].
 */
class OsnmaIodNavDataTest {

    // ------------------------------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------------------------------

    private fun buildCedWord(wordType: Int, iod: Int, salt: Int = 0): ByteArray {
        require(wordType in 1..4)
        require(iod in 0..1023)
        val w = ByteArray(16)
        Bits.write(w, 0, 6, wordType.toLong())
        Bits.write(w, 6, 10, iod.toLong())
        val seed = ((wordType * 37 + iod * 17 + salt * 53) and 0xFF)
        for (i in 2 until 16) {
            w[i] = ((seed + i * 13) and 0xFF).toByte()
        }
        return w
    }

    private fun buildWt5Word(
        payloadTag: Int,
        wn: Int = 1400,
        tow: Int = 300,
        spare: Int = 0
    ): ByteArray {
        val w = ByteArray(16)
        Bits.write(w, 0, 6, 5L)
        // Authenticated WT 5 slice is bits 6..72 (67 bits: ai0..ai2, SF1..5, BGDs, HS, DVS)
        Bits.write(w, 6, 32, payloadTag.toLong() and 0xFFFFFFFFL)
        Bits.write(w, 38, 35, ((payloadTag.toLong() * 31L + 7L) and 0x7FFFFFFFFL))
        // Unauthenticated trailing fields: WN (73..84), TOW (85..104), spare (105..127)
        Bits.write(w, 73, 12, wn.toLong() and 0xFFFL)
        Bits.write(w, 85, 20, tow.toLong() and 0xFFFFFL)
        Bits.write(w, 105, 23, spare.toLong() and 0x7FFFFFL)
        return w
    }

    private fun buildWordPage(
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
        assertTrue(page.crcOk)
        return page
    }

    private fun replaceWordKeepingOsnma(template: InavPage, newWord: ByteArray): InavPage {
        val bits = template.toByteArray()
        Bits.copy(newWord, 0, bits, 2, 112)
        Bits.copy(newWord, 112, bits, 116, 16)
        val crc = Crc24q.compute(bits, 0, InavPage.CRC_OFFSET)
        Bits.write(bits, InavPage.CRC_OFFSET, 24, crc.toLong())
        val page = InavPage.fromAndroid(bits)!!
        assertTrue(page.crcOk)
        return page
    }

    private fun assembleCedBits(
        wt1: ByteArray,
        wt2: ByteArray,
        wt3: ByteArray,
        wt4: ByteArray,
        wt5: ByteArray
    ): ByteArray {
        val out = ByteArray((NavDataStore.CED_BITS + 7) / 8)
        Bits.copy(wt1, 6, out, 0, 120)
        Bits.copy(wt2, 6, out, 120, 120)
        Bits.copy(wt3, 6, out, 240, 122)
        Bits.copy(wt4, 6, out, 362, 120)
        Bits.copy(wt5, 6, out, 482, 67)
        return out
    }

    private fun readIodFromCed(cedBits: ByteArray, wordType: Int): Int {
        val offset = when (wordType) {
            1 -> 0
            2 -> 120
            3 -> 240
            4 -> 362
            else -> throw IllegalArgumentException("Unexpected wordType $wordType")
        }
        return Bits.readInt(cedBits, offset, 10)
    }

    private fun computeTagMac(
        key: TeslaKey,
        gstTag: Gst,
        prnd: Int?,
        prna: Int,
        ctr: Int,
        nmaStatus: NmaStatus,
        cedBits: ByteArray
    ): ByteArray {
        val w = BitWriter(96)
        if (prnd != null) w.put(prnd.toLong(), 8)
        w.put(prna.toLong(), 8)
            .put(gstTag.wn.toLong(), 12)
            .put(gstTag.tow.toLong(), 20)
            .put(ctr.toLong(), 8)
            .put(nmaStatus.ordinal.toLong(), 2)
            .putBits(cedBits, 0, NavDataStore.CED_BITS)
        return OsnmaCrypto.hmacSha256(key.data, w.toByteArray())
    }

    private fun writeMacseq(
        mack: ByteArray,
        macseqKey: TeslaKey,
        prna: Int,
        gstMack: Gst,
        tagSizeBits: Int,
        usedSlots: Set<Int> = emptySet()
    ) {
        val chain = macseqKey.chain
        val msg = (gstMack.tow / 30) % 2
        val step = tagSizeBits + 16
        val numTags = (Mack.MACK_BITS - chain.keySizeBits) / step
        for (j in 1 until numTags) {
            if (j in usedSlots) continue
            val slot = MacLookupTable.slot(chain.macLookupTable, msg, j) ?: continue
            if (slot is MacLtSlot.Fixed) {
                val slotPrnd = if (slot.selfAuth) prna else if (prna == 35) 34 else 35
                val adkdCode = when (slot.adkd) {
                    Adkd.INAV_CED -> 0
                    Adkd.INAV_TIMING -> 4
                    Adkd.SLOW_MAC -> 12
                    Adkd.RESERVED -> 0
                }
                val infoOff = j * step + tagSizeBits
                Bits.write(mack, infoOff, 8, slotPrnd.toLong())
                Bits.write(mack, infoOff + 8, 4, adkdCode.toLong())
                Bits.write(mack, infoOff + 12, 4, 1L)
            }
        }
        val flex = MacLookupTable.flexIndices(chain.macLookupTable, msg)!!
        val w = BitWriter(64)
            .put(prna.toLong(), 8)
            .put(gstMack.wn.toLong(), 12)
            .put(gstMack.tow.toLong(), 20)
        for (idx in flex) {
            w.putBits(mack, idx * step + tagSizeBits, 16)
        }
        val macseq = Bits.read(OsnmaCrypto.hmacSha256(macseqKey.data, w.toByteArray()), 0, 12)
        Bits.write(mack, tagSizeBits, 12, macseq)
    }

    private fun operationalHeaderByte(chainId: Int = 1): Byte =
        ((NmaStatus.OPERATIONAL.ordinal shl 6) or (chainId shl 4) or
            (Cpks.NOMINAL.ordinal shl 1)).toByte()

    private fun feedKeySubframe(
        engine: OsnmaEngine,
        svn: Int,
        key: TeslaKey,
        headerByte: Byte = operationalHeaderByte(key.chain.chainId)
    ) {
        val mack = ByteArray(SubframeLayout.MACK_BYTES)
        Bits.copy(key.data, 0, mack, key.chain.keyOffsetBits, key.chain.keySizeBits)
        val dummyWord = ByteArray(16).also { Bits.write(it, 0, 6, 0L) }
        for (p in 0 until SubframeLayout.PAGES) {
            val hdr = if (p == 0) headerByte else 0x01
            val slice = mack.copyOfRange(p * 4, p * 4 + 4)
            engine.feedPage(
                svn,
                key.gstSubframe.addSeconds(1 + 2 * p),
                buildWordPage(dummyWord, hdr, slice)
            )
        }
    }

    private fun feedFullMackSubframe(
        engine: OsnmaEngine,
        svn: Int,
        sf: Gst,
        mack: ByteArray,
        headerByte: Byte = operationalHeaderByte(),
        pageWords: Map<Int, ByteArray> = emptyMap(),
        timeCertainSlots: Set<Int> = (0 until SubframeLayout.PAGES).toSet()
    ) {
        val filler = ByteArray(16).also { Bits.write(it, 0, 6, 0L) }
        for (p in 0 until SubframeLayout.PAGES) {
            val hdr = if (p == 0) headerByte else 0x01
            val slice = mack.copyOfRange(p * 4, p * 4 + 4)
            val word = pageWords[p] ?: filler
            engine.feedPage(
                svn,
                sf.addSeconds(1 + 2 * p),
                buildWordPage(word, hdr, slice),
                timeCertain = p in timeCertainSlots
            )
        }
    }

    private fun standardChain(
        keySizeBytes: Int = 16,
        tagSizeBits: Int = 40,
        macLookupTable: Int = 33
    ): TeslaChain = TeslaChain(
        chainId = 1,
        hashFunction = HashFunction.SHA_256,
        macFunction = MacFunction.HMAC_SHA_256,
        keySizeBytes = keySizeBytes,
        tagSizeBits = tagSizeBits,
        macLookupTable = macLookupTable,
        alpha = 0x112233445566L
    )

    // ------------------------------------------------------------------------------------------
    // 1. Mixed-IOD false-alarm regression (unit + real GSC config1 + synthetic COP=2)
    // ------------------------------------------------------------------------------------------

    @Test
    fun mixedIod_unitNavDataStore_baselineMixesWhileIodGroupingRefuses() {
        val svn = 11
        val sf0 = Gst(1400, 30)
        val sf1 = Gst(1400, 60)
        val sf2 = Gst(1400, 90)

        val baseline = NavDataStore(iodGrouping = false)
        val grouped = NavDataStore(iodGrouping = true)

        val oldWords = listOf(
            buildCedWord(1, 76), buildCedWord(2, 76), buildCedWord(3, 76), buildCedWord(4, 76),
            buildWt5Word(1, 1400, sf0.tow + 25)
        )
        oldWords.forEachIndexed { idx, w ->
            baseline.feed(svn, sf0.addSeconds(1 + 2 * idx), w)
            grouped.feed(svn, sf0.addSeconds(1 + 2 * idx), w)
        }

        // Next subframe switches to IOD 77, but WT 1 is dropped
        val newPartial = listOf(
            buildCedWord(2, 77), buildCedWord(4, 77), buildCedWord(3, 77),
            buildWt5Word(1, 1400, sf1.tow + 25)
        )
        newPartial.forEachIndexed { idx, w ->
            baseline.feed(svn, sf1.addSeconds(1 + 2 * idx), w)
            grouped.feed(svn, sf1.addSeconds(1 + 2 * idx), w)
        }

        // Legacy ungrouped store mixes WT 1 (IOD 76) with WT 2..4 (IOD 77)
        val mixed = baseline.cedAndStatus(svn, sf1)
        assertNotNull(mixed)
        assertEquals(1, mixed!!.maxAge)
        assertEquals(76, readIodFromCed(mixed.bits, 1))
        assertEquals(77, readIodFromCed(mixed.bits, 2))
        assertEquals(77, readIodFromCed(mixed.bits, 3))
        assertEquals(77, readIodFromCed(mixed.bits, 4))

        // IOD-grouped store refuses to mix IOD 76 and IOD 77
        assertNull(grouped.cedAndStatus(svn, sf1))

        // Once WT 1 (IOD 77) arrives in sf2, the new IOD completes cleanly
        grouped.feed(svn, sf2.addSeconds(21), buildCedWord(1, 77))
        grouped.feed(svn, sf2.addSeconds(25), buildWt5Word(1, 1400, sf2.tow + 25))
        val complete = grouped.cedAndStatus(svn, sf2)
        assertNotNull(complete)
        assertEquals(0, complete!!.maxAge)
        for (wt in 1..4) {
            assertEquals(77, readIodFromCed(complete.bits, wt))
        }
    }

    @Test
    fun mixedIod_realConfig1Cutover_baselineFailsTagWhileIodLinkRecoversCleanly() {
        val pages = config1Pages
        val kroot = config1Kroot
        val targetSvn = 11
        val prevSf = Gst(1251, 277230) // IOD 76
        val cutoverSf = Gst(1251, 277260) // IOD 77

        // Real WT 2 & WT 4 from prevSf (IOD 76) used to create a mid-subframe cutover at cutoverSf
        val oldWt2 = pages.first {
            it.svn == targetSvn && it.gst.subframe() == prevSf && it.page.wordType == 2
        }.page.word
        val oldWt4 = pages.first {
            it.svn == targetSvn && it.gst.subframe() == prevSf && it.page.wordType == 4
        }.page.word

        val baseline = OsnmaEngine(
            Bits.fromHex(TestVectors.MERKLE_ROOT_1),
            listOf(TestVectors.publicKey1()),
            builtInKroots = listOf(kroot),
            config = OsnmaConfig.BASELINE
        )
        val iodOnly = OsnmaEngine(
            Bits.fromHex(TestVectors.MERKLE_ROOT_1),
            listOf(TestVectors.publicKey1()),
            builtInKroots = listOf(kroot),
            config = OsnmaConfig.BASELINE.copy(iodNavDataLink = true)
        )
        val fullDefault = OsnmaEngine(
            Bits.fromHex(TestVectors.MERKLE_ROOT_1),
            listOf(TestVectors.publicKey1()),
            builtInKroots = listOf(kroot),
            config = OsnmaConfig()
        )

        for (p in pages) {
            val pageToFeed = if (p.svn == targetSvn && p.gst.subframe() == cutoverSf) {
                when (p.page.wordType) {
                    2 -> replaceWordKeepingOsnma(p.page, oldWt2)
                    4 -> replaceWordKeepingOsnma(p.page, oldWt4)
                    else -> p.page
                }
            } else {
                p.page
            }
            baseline.feedPage(p.svn, p.gst, pageToFeed)
            iodOnly.feedPage(p.svn, p.gst, pageToFeed)
            fullDefault.feedPage(p.svn, p.gst, pageToFeed)
        }
        baseline.flushSubframe()
        iodOnly.flushSubframe()
        fullDefault.flushSubframe()

        // BASELINE mixes IOD 76 WT 2/4 with IOD 77 WT 1/3 in cutoverSf -> spurious tagsFailed
        assertTrue(
            "Expected BASELINE to produce false tag failure on mixed IOD",
            baseline.statistics.tagsFailed > 0
        )
        val baseSat = baseline.status().satellites.first { it.svn == targetSvn }
        assertTrue(baseSat.tagsFailed > 0)

        // iodNavDataLink refuses to mix IODs (0 failures) and authenticates once IOD 77 completes
        for (engine in listOf(iodOnly, fullDefault)) {
            assertEquals(0, engine.statistics.tagsFailed)
            val sat = engine.status().satellites.first { it.svn == targetSvn }
            assertEquals(0, sat.tagsFailed)
            assertTrue(sat.cedAuthenticated)
            assertTrue(sat.cedCurrent)
            assertTrue(sat.tagsOk > 0)
        }

        // Also check dropping WT 1 on unmodified config1 at cutoverSf: 0 failures & clean recovery
        val droppedWt1 = OsnmaEngine(
            Bits.fromHex(TestVectors.MERKLE_ROOT_1),
            listOf(TestVectors.publicKey1()),
            builtInKroots = listOf(kroot),
            config = OsnmaConfig()
        )
        var cedCurrentRightAfterCutover: Boolean? = null
        for (p in pages) {
            if (p.svn == targetSvn && p.gst.subframe() == cutoverSf && p.page.wordType == 1) {
                continue
            }
            droppedWt1.feedPage(p.svn, p.gst, p.page)
            if (cedCurrentRightAfterCutover == null && p.gst >= cutoverSf.addSeconds(27)) {
                cedCurrentRightAfterCutover = droppedWt1.status().satellites
                    .first { it.svn == targetSvn }.cedCurrent
            }
        }
        droppedWt1.flushSubframe()
        assertFalse(cedCurrentRightAfterCutover!!)
        assertEquals(0, droppedWt1.statistics.tagsFailed)
        val recoveredSat = droppedWt1.status().satellites.first { it.svn == targetSvn }
        assertTrue(recoveredSat.cedAuthenticated)
        assertTrue(recoveredSat.cedCurrent)
    }

    @Test
    fun mixedIod_syntheticCop2_droppedWordAtCutoverFailsBaselinePassesIodLink() {
        val chain = standardChain()
        val sf0 = Gst(1400, 30)
        val sf1 = Gst(1400, 60)
        val sf2 = Gst(1400, 90)
        val sf3 = Gst(1400, 120)
        val sf4 = Gst(1400, 150)

        val k4 = TeslaKey(Bits.fromHex("0123456789ABCDEF1020304050607080"), chain, sf4)
        val k3 = k4.previous()
        val k2 = k3.previous()
        val k1 = k2.previous()
        val k0 = k1.previous()

        val svn = 6
        val iod76 = (1..4).map { buildCedWord(it, 76) }
        val iod77 = (1..4).map { buildCedWord(it, 77) }
        val wt5Sf0 = buildWt5Word(1, 1400, sf0.tow + 25)
        val wt5Sf1 = buildWt5Word(1, 1400, sf1.tow + 25)
        val wt5Sf2 = buildWt5Word(1, 1400, sf2.tow + 25)
        val ced77 = assembleCedBits(iod77[0], iod77[1], iod77[2], iod77[3], wt5Sf1)

        // MACK in sf2 authenticates gstNav = sf1 with COP = 2 over true IOD 77
        val mackSf2 = ByteArray(SubframeLayout.MACK_BYTES)
        val tagSf2 = computeTagMac(k3, sf2, null, svn, 1, NmaStatus.OPERATIONAL, ced77)
        Bits.copy(tagSf2, 0, mackSf2, 0, chain.tagSizeBits)
        Bits.write(mackSf2, chain.tagSizeBits + 12, 4, 2L) // COP = 2
        writeMacseq(mackSf2, k3, svn, sf2, chain.tagSizeBits)

        // MACK in sf3 authenticates gstNav = sf2 with COP = 3 over true IOD 77
        val mackSf3 = ByteArray(SubframeLayout.MACK_BYTES)
        val tagSf3 = computeTagMac(k4, sf3, null, svn, 1, NmaStatus.OPERATIONAL, ced77)
        Bits.copy(tagSf3, 0, mackSf3, 0, chain.tagSizeBits)
        Bits.write(mackSf3, chain.tagSizeBits + 12, 4, 3L)
        writeMacseq(mackSf3, k4, svn, sf3, chain.tagSizeBits)
        Bits.copy(k3.data, 0, mackSf3, chain.keyOffsetBits, chain.keySizeBits)

        fun runWith(config: OsnmaConfig): OsnmaEngine {
            val engine = OsnmaEngine(merkleRoot = null, storedKey = k0.toStored(), config = config)
            // sf0: complete IOD 76
            engine.feedPage(svn, sf0.addSeconds(1), buildWordPage(iod76[1]))
            engine.feedPage(svn, sf0.addSeconds(3), buildWordPage(iod76[3]))
            engine.feedPage(svn, sf0.addSeconds(21), buildWordPage(iod76[0]))
            engine.feedPage(svn, sf0.addSeconds(23), buildWordPage(iod76[2]))
            engine.feedPage(svn, sf0.addSeconds(25), buildWordPage(wt5Sf0))
            // sf1: IOD 77 with WT 1 dropped
            engine.feedPage(svn, sf1.addSeconds(1), buildWordPage(iod77[1]))
            engine.feedPage(svn, sf1.addSeconds(3), buildWordPage(iod77[3]))
            engine.feedPage(svn, sf1.addSeconds(23), buildWordPage(iod77[2]))
            engine.feedPage(svn, sf1.addSeconds(25), buildWordPage(wt5Sf1))
            // sf2: MACK for sf1 (COP=2) + late WT 1 (IOD 77) at slot 10 (after forwardDeadline)
            feedFullMackSubframe(
                engine, svn, sf2, mackSf2,
                pageWords = mapOf(10 to iod77[0], 12 to wt5Sf2)
            )
            // sf3: MACK for sf2 + key k3
            feedFullMackSubframe(engine, svn, sf3, mackSf3)
            // sf4: key k4
            feedKeySubframe(engine, svn, k4)
            engine.flushSubframe()
            return engine
        }

        val base = runWith(OsnmaConfig.BASELINE)
        assertEquals(1, base.statistics.tagsFailed)

        val iod = runWith(OsnmaConfig.BASELINE.copy(iodNavDataLink = true))
        assertEquals(0, iod.statistics.tagsFailed)
        assertEquals(1, iod.statistics.tagsOkAdkd0)
        assertTrue(iod.status().satellites.first { it.svn == svn }.cedAuthenticated)
    }

    // ------------------------------------------------------------------------------------------
    // 2. Forward IOD link at standard T_S = 30 s
    // ------------------------------------------------------------------------------------------

    @Test
    fun forwardIodLink_unitAndRealConfig1_authenticates30sEarlier() {
        // Unit check on NavDataStore
        val store = NavDataStore(iodGrouping = true)
        val sf0 = Gst(1400, 30)
        val sf1 = Gst(1400, 60)
        val deadline = sf1.addSeconds(21)

        store.feed(7, sf0.addSeconds(21), buildCedWord(1, 42))
        store.feed(7, sf0.addSeconds(23), buildCedWord(3, 42))
        store.feed(7, sf0.addSeconds(25), buildWt5Word(3, 1400, sf0.tow + 25))
        store.feed(7, sf1.addSeconds(1), buildCedWord(2, 42))
        store.feed(7, sf1.addSeconds(3), buildCedWord(4, 42))

        assertNull(store.cedAndStatus(7, sf0))
        val linked = store.cedAndStatus(7, sf0, cop = 1, forwardDeadline = deadline)
        assertNotNull(linked)
        assertTrue(linked!!.forwardLinked)
        assertEquals(0, linked.maxAge)

        // End-to-end on real GSC configuration1(): start at slot 10 of 277290 (only WT 1, 3, 5)
        val sfPrev = Gst(1251, 277290)
        val sfTag = Gst(1251, 277320)
        val sfKey = Gst(1251, 277350)
        val sfNextKey = Gst(1251, 277380)

        val startGst = sfPrev.addSeconds(21) // Slot 10: skips WT 2 (+1) & WT 4 (+3) in sfPrev
        val kroot = config1Kroot
        val sliced = config1Pages.filter { it.gst >= startGst && it.gst.subframe() <= sfNextKey }

        val baseline = OsnmaEngine(
            Bits.fromHex(TestVectors.MERKLE_ROOT_1),
            listOf(TestVectors.publicKey1()),
            builtInKroots = listOf(kroot),
            config = OsnmaConfig.BASELINE
        )
        val iodOnly = OsnmaEngine(
            Bits.fromHex(TestVectors.MERKLE_ROOT_1),
            listOf(TestVectors.publicKey1()),
            builtInKroots = listOf(kroot),
            config = OsnmaConfig.BASELINE.copy(iodNavDataLink = true)
        )

        // Feed through sfKey (when sfTag's tags for sfPrev are verified)
        val throughKey = sliced.filter { it.gst.subframe() <= sfKey }
        for (p in throughKey) {
            baseline.feedPage(p.svn, p.gst, p.page)
            iodOnly.feedPage(p.svn, p.gst, p.page)
        }
        baseline.flushSubframe()
        iodOnly.flushSubframe()

        assertEquals(0, baseline.statistics.tagsFailed)
        assertEquals(0, baseline.statistics.tagsOkAdkd0)
        assertTrue(baseline.status().authenticatedSatellites.isEmpty())

        assertEquals(0, iodOnly.statistics.tagsFailed)
        assertTrue(
            "Expected ADKD 0 tags authenticated via forward IOD link",
            iodOnly.statistics.tagsOkAdkd0 > 0
        )
        assertTrue(
            "Expected iodForwardLinkedTags > 0",
            iodOnly.optimizationStatistics.iodForwardLinkedTags > 0
        )
        val authSats = iodOnly.status().authenticatedSatellites
        assertTrue("Expected authenticated satellites 30 s earlier", authSats.isNotEmpty())
        authSats.forEach {
            assertTrue(it.cedCurrent)
            assertTrue(it.cedAuthenticated)
        }

        // Continuing 30 s further through sfNextKey lets BASELINE catch up
        for (p in sliced.filter { it.gst.subframe() == sfNextKey }) {
            baseline.feedPage(p.svn, p.gst, p.page)
            iodOnly.feedPage(p.svn, p.gst, p.page)
        }
        baseline.flushSubframe()
        iodOnly.flushSubframe()
        assertTrue(baseline.status().authenticatedSatellites.isNotEmpty())
        assertEquals(0, iodOnly.statistics.tagsFailed)
    }

    @Test
    fun forwardIodLink_differentIodInTagSubframe_doesNotMixOrProduceFalseFailure() {
        // Unit check on NavDataStore
        val store = NavDataStore(iodGrouping = true)
        val sf0 = Gst(1400, 30)
        val sf1 = Gst(1400, 60)
        store.feed(11, sf0.addSeconds(21), buildCedWord(1, 76))
        store.feed(11, sf0.addSeconds(23), buildCedWord(3, 76))
        store.feed(11, sf0.addSeconds(25), buildWt5Word(1, 1400, sf0.tow + 25))
        // Different IOD in sf1 slots 0..1
        store.feed(11, sf1.addSeconds(1), buildCedWord(2, 77))
        store.feed(11, sf1.addSeconds(3), buildCedWord(4, 77))

        assertNull(store.cedAndStatus(11, sf0, cop = 1, forwardDeadline = sf1.addSeconds(21)))

        // End-to-end on real GSC configuration1() across 277230 (IOD 76) -> 277260 (IOD 77)
        val sfPrev = Gst(1251, 277230)
        val sfTag = Gst(1251, 277260)
        val sfKey = Gst(1251, 277290)
        val sfNextKey = Gst(1251, 277320)
        val changedSvn = 11 // IOD 76 in 277230, IOD 77 in 277260

        val engine = OsnmaEngine(
            Bits.fromHex(TestVectors.MERKLE_ROOT_1),
            listOf(TestVectors.publicKey1()),
            builtInKroots = listOf(config1Kroot),
            config = OsnmaConfig.BASELINE.copy(iodNavDataLink = true)
        )
        val startGst = sfPrev.addSeconds(21) // Only WT 1, 3, 5 of IOD 76 in 277230
        val throughKey = config1Pages.filter { it.gst >= startGst && it.gst.subframe() <= sfKey }
        for (p in throughKey) {
            engine.feedPage(p.svn, p.gst, p.page)
        }
        engine.flushSubframe()

        assertEquals(0, engine.statistics.tagsFailed)
        // SVN 11 changed IOD 76 -> 77 between sfPrev and sfTag, so sfTag's tag cannot forward-link
        val satAtKey = engine.status().satellites.first { it.svn == changedSvn }
        assertEquals(0, satAtKey.tagsFailed)
        assertFalse(satAtKey.cedAuthenticated)

        // Next subframe authenticates SVN 11 cleanly on complete IOD 77
        for (p in config1Pages.filter { it.gst.subframe() == sfNextKey }) {
            engine.feedPage(p.svn, p.gst, p.page)
        }
        engine.flushSubframe()
        assertEquals(0, engine.statistics.tagsFailed)
        val satAfterNext = engine.status().satellites.first { it.svn == changedSvn }
        assertTrue(satAfterNext.cedAuthenticated)
        assertTrue(satAfterNext.cedCurrent)
    }

    @Test
    fun forwardIodLink_missingWordAfterKeyStartMinus30_rejectedThenAuthenticatesNextSubframe() {
        val sf0 = Gst(1400, 30)
        val sf1 = Gst(1400, 60)
        val deadline = sf1.addSeconds(21)

        // Unit check: missing WT 1 (slot 10: +21..+23), WT 3 (slot 11: +23..+25),
        // or WT 5 (slot 12: +25..+27) in sf0 arriving in sf1 are all strictly rejected
        val lateSlots = listOf(1 to 21, 3 to 23, 5 to 25)
        for ((missingWt, lateOffset) in lateSlots) {
            val store = NavDataStore(iodGrouping = true)
            val allWords = mapOf(
                2 to (1 to buildCedWord(2, 55)),
                4 to (3 to buildCedWord(4, 55)),
                1 to (21 to buildCedWord(1, 55)),
                3 to (23 to buildCedWord(3, 55)),
                5 to (25 to buildWt5Word(1, 1400, sf0.tow + 25))
            )
            for ((wt, pair) in allWords) {
                if (wt != missingWt) {
                    store.feed(8, sf0.addSeconds(pair.first), pair.second)
                }
            }
            // Deliver the missing word at its real late slot in sf1 (+21/+23/+25)
            val lateWord = if (missingWt == 5) {
                buildWt5Word(1, 1400, sf1.tow + lateOffset)
            } else {
                buildCedWord(missingWt, 55)
            }
            // Also refresh a valid IOD word in sf1 so WT 5 can link in sf1
            store.feed(8, sf1.addSeconds(1), buildCedWord(2, 55))
            store.feed(8, sf1.addSeconds(lateOffset), lateWord)

            assertNull(
                "Missing WT $missingWt arriving at +$lateOffset (end +${lateOffset + 2}) " +
                    "must be rejected against deadline +21",
                store.cedAndStatus(8, sf0, cop = 1, forwardDeadline = deadline)
            )
            // Next subframe (gstNav = sf1) uses it normally with forwardLinked == false
            val nextSf = store.cedAndStatus(
                8, sf1, cop = 1, forwardDeadline = sf1.addSubframes(1).addSeconds(21)
            )
            assertNotNull(nextSf)
            assertFalse(nextSf!!.forwardLinked)
        }

        // End-to-end on real GSC config1: drop WT 1 of SVN 11 in 277290 (so WT 1 arrives at slot 10
        // of 277320, pageEnd = +23 > +21)
        val sfPrev = Gst(1251, 277290)
        val sfTag = Gst(1251, 277320)
        val sfKey = Gst(1251, 277350)
        val sfNextKey = Gst(1251, 277380)
        val targetSvn = 11

        val engine = OsnmaEngine(
            Bits.fromHex(TestVectors.MERKLE_ROOT_1),
            listOf(TestVectors.publicKey1()),
            builtInKroots = listOf(config1Kroot),
            config = OsnmaConfig.BASELINE.copy(iodNavDataLink = true)
        )
        val slice = config1Pages.filter {
            it.gst.subframe() >= sfPrev && it.gst.subframe() <= sfNextKey
        }
        for (p in slice.filter { it.gst.subframe() <= sfKey }) {
            if (p.svn == targetSvn && p.gst.subframe() == sfPrev && p.page.wordType == 1) continue
            engine.feedPage(p.svn, p.gst, p.page)
        }
        engine.flushSubframe()

        assertEquals(0, engine.statistics.tagsFailed)
        assertEquals(0, engine.optimizationStatistics.iodForwardLinkedTags)
        val satBeforeNext = engine.status().satellites.first { it.svn == targetSvn }
        assertFalse(satBeforeNext.cedAuthenticated)
        assertEquals(0, satBeforeNext.cedAuthBits)

        // In sfNextKey, sfTag's complete CED authenticates normally (not forward-linked)
        for (p in slice.filter { it.gst.subframe() == sfNextKey }) {
            engine.feedPage(p.svn, p.gst, p.page)
        }
        engine.flushSubframe()
        assertEquals(0, engine.statistics.tagsFailed)
        assertEquals(0, engine.optimizationStatistics.iodForwardLinkedTags)
        val satAfterNext = engine.status().satellites.first { it.svn == targetSvn }
        assertTrue(satAfterNext.cedAuthenticated)
        assertTrue(satAfterNext.cedCurrent)
    }

    @Test
    fun forwardIodLink_exactPageEndBoundarySubframeAlignedAndTimeUncertainFailClosed() {
        val sf0 = Gst(1400, 30)
        val sf1 = Gst(1400, 60)
        val deadline = sf1.addSeconds(21)

        fun probeWithWt4Gst(wt4Gst: Gst): NavData? {
            val store = NavDataStore(iodGrouping = true)
            store.feed(9, sf0.addSeconds(21), buildCedWord(1, 33))
            store.feed(9, sf0.addSeconds(23), buildCedWord(3, 33))
            store.feed(9, sf0.addSeconds(25), buildWt5Word(1, 1400, sf0.tow + 25))
            store.feed(9, sf1.addSeconds(1), buildCedWord(2, 33))
            store.feed(9, wt4Gst, buildCedWord(4, 33))
            return store.cedAndStatus(9, sf0, cop = 1, forwardDeadline = deadline)
        }

        // Exact boundary: gstTag + 19 -> pageEnd = gstTag + 21 == forwardDeadline -> ACCEPTED
        val atBoundary = probeWithWt4Gst(sf1.addSeconds(19))
        assertNotNull(atBoundary)
        assertTrue(atBoundary!!.forwardLinked)
        assertEquals(0, atBoundary.maxAge)

        // One slot past boundary: gstTag + 21 -> pageEnd = gstTag + 23 > deadline -> REJECTED
        assertNull(probeWithWt4Gst(sf1.addSeconds(21)))

        // Subframe-aligned feed in gstTag (isSubframe == true): pageEnd = +31 -> FAILS CLOSED
        assertNull(probeWithWt4Gst(sf1))

        // Engine-level timeCertain = false in gstTag feeds gst.subframe() -> fails closed at T_S
        val chain = standardChain()
        val sf2 = Gst(1400, 90)
        val k2 = TeslaKey(Bits.fromHex("112233445566778899AABBCCDDEEFF00"), chain, sf2)
        val k1 = k2.previous()
        val k0 = k1.previous()
        val svn = 6
        val words = (1..4).map { buildCedWord(it, 80) }
        val wt5 = buildWt5Word(2, 1400, sf0.tow + 25)
        val cedBits = assembleCedBits(words[0], words[1], words[2], words[3], wt5)

        val mackSf1 = ByteArray(SubframeLayout.MACK_BYTES)
        val tag0 = computeTagMac(k2, sf1, null, svn, 1, NmaStatus.OPERATIONAL, cedBits)
        Bits.copy(tag0, 0, mackSf1, 0, chain.tagSizeBits)
        Bits.write(mackSf1, chain.tagSizeBits + 12, 4, 1L)
        writeMacseq(mackSf1, k2, svn, sf1, chain.tagSizeBits)

        val engine = OsnmaEngine(
            merkleRoot = null,
            storedKey = k0.toStored(),
            config = OsnmaConfig.BASELINE.copy(iodNavDataLink = true)
        )
        // sf0: WT 1, 3, 5
        engine.feedPage(svn, sf0.addSeconds(21), buildWordPage(words[0]))
        engine.feedPage(svn, sf0.addSeconds(23), buildWordPage(words[2]))
        engine.feedPage(svn, sf0.addSeconds(25), buildWordPage(wt5))
        // sf1: WT 2 and WT 4 arrive with timeCertain = false (no OSNMA from those pages),
        // while a separate satellite delivers page 0/1 MACK? Keep SVN 6's MACK on pages 0..1 via
        // certain pages carrying WT 0, and deliver WT 2/4 at slots 2..3 with timeCertain = false.
        val filler = ByteArray(16).also { Bits.write(it, 0, 6, 0L) }
        val hdr = operationalHeaderByte()
        for (p in 0 until SubframeLayout.PAGES) {
            val h = if (p == 0) hdr else 0x01
            val slice = mackSf1.copyOfRange(p * 4, p * 4 + 4)
            engine.feedPage(svn, sf1.addSeconds(1 + 2 * p), buildWordPage(filler, h, slice))
        }
        engine.feedPage(svn, sf1.addSeconds(5), buildWordPage(words[1]), timeCertain = false)
        engine.feedPage(svn, sf1.addSeconds(7), buildWordPage(words[3]), timeCertain = false)
        feedKeySubframe(engine, svn, k2)
        engine.flushSubframe()

        assertEquals(0, engine.statistics.tagsFailed)
        assertEquals(0, engine.statistics.tagsOkAdkd0)
        assertEquals(0, engine.optimizationStatistics.iodForwardLinkedTags)
    }

    @Test
    fun teslaChain_keyStartOffsetSeconds_dynamicAcrossKeyAndTagSizes() {
        val cases = listOf(
            Triple(16, 40, 21), // 128-bit key / 40-bit tag: keyOffset=336, page 10 -> +21 s
            Triple(32, 40, 15), // 256-bit key / 40-bit tag: keyOffset=224, page 7  -> +15 s
            Triple(32, 32, 13), // 256-bit key / 32-bit tag: keyOffset=192, page 6  -> +13 s
            Triple(24, 40, 17), // 192-bit key / 40-bit tag: keyOffset=280, page 8  -> +17 s
            Triple(12, 32, 25), //  96-bit key / 32-bit tag: keyOffset=384, page 12 -> +25 s
            Triple(12, 20, 23), //  96-bit key / 20-bit tag: keyOffset=360, page 11 -> +23 s
            Triple(16, 28, 23)  // 128-bit key / 28-bit tag: keyOffset=352, page 11 -> +23 s
        )
        for ((ksBytes, tsBits, expectedOffset) in cases) {
            val chain = standardChain(keySizeBytes = ksBytes, tagSizeBits = tsBits)
            assertEquals(
                "KS=${ksBytes * 8}/TS=$tsBits keyStartOffsetSeconds",
                expectedOffset,
                chain.keyStartOffsetSeconds
            )
        }

        // End-to-end check on 256-bit key / 40-bit tag (keyStartOffsetSeconds = +15 s, MACLT 40):
        // WT 4 at +13 (pageEnd +15 <= +15) is accepted; at +15 (pageEnd +17 > +15) is rejected
        val chain256 = standardChain(keySizeBytes = 32, tagSizeBits = 40, macLookupTable = 40)
        assertEquals(15, chain256.keyStartOffsetSeconds)

        val sf0 = Gst(1400, 30)
        val sf1 = Gst(1400, 60)
        val sf2 = Gst(1400, 90)
        val k2 = TeslaKey(ByteArray(32) { (it * 5 + 3).toByte() }, chain256, sf2)
        val k1 = k2.previous()
        val k0 = k1.previous()

        val svn = 6
        val words = (1..4).map { buildCedWord(it, 64) }
        val wt5 = buildWt5Word(1, 1400, sf0.tow + 25)
        val cedBits = assembleCedBits(words[0], words[1], words[2], words[3], wt5)

        val mackSf1 = ByteArray(SubframeLayout.MACK_BYTES)
        val tag0 = computeTagMac(k2, sf1, null, svn, 1, NmaStatus.OPERATIONAL, cedBits)
        Bits.copy(tag0, 0, mackSf1, 0, chain256.tagSizeBits)
        Bits.write(mackSf1, chain256.tagSizeBits + 12, 4, 1L)
        writeMacseq(mackSf1, k2, svn, sf1, chain256.tagSizeBits)

        fun runAtWt4Slot(wt4Slot: Int): OsnmaEngine {
            val engine = OsnmaEngine(
                merkleRoot = null,
                storedKey = k0.toStored(),
                config = OsnmaConfig.BASELINE.copy(iodNavDataLink = true)
            )
            engine.feedPage(svn, sf0.addSeconds(21), buildWordPage(words[0]))
            engine.feedPage(svn, sf0.addSeconds(23), buildWordPage(words[2]))
            engine.feedPage(svn, sf0.addSeconds(25), buildWordPage(wt5))
            feedFullMackSubframe(
                engine, svn, sf1, mackSf1,
                pageWords = mapOf(0 to words[1], wt4Slot to words[3])
            )
            feedKeySubframe(engine, svn, k2)
            engine.flushSubframe()
            return engine
        }

        // Slot 6 (+13 -> pageEnd +15 <= +15): ACCEPTED
        val accepted = runAtWt4Slot(6)
        assertEquals(0, accepted.statistics.tagsFailed)
        assertEquals(1, accepted.statistics.tagsOkAdkd0)
        assertEquals(1, accepted.optimizationStatistics.iodForwardLinkedTags)

        // Slot 7 (+15 -> pageEnd +17 > +15, even though < +21): REJECTED
        val rejected = runAtWt4Slot(7)
        assertEquals(0, rejected.statistics.tagsFailed)
        assertEquals(0, rejected.statistics.tagsOkAdkd0)
        assertEquals(0, rejected.optimizationStatistics.iodForwardLinkedTags)
    }

    @Test
    fun forwardIodLink_partialMack_enforcesSec551TagInfoCutoff() {
        val chain = standardChain(keySizeBytes = 16, tagSizeBits = 40, macLookupTable = 33)
        val sf0 = Gst(1400, 30)
        val sf1 = Gst(1400, 60)
        val sf2 = Gst(1400, 90)
        val k2 = TeslaKey(Bits.fromHex("A1B2C3D4E5F60718293A4B5C6D7E8F90"), chain, sf2)
        val k1 = k2.previous()
        val k0 = k1.previous()

        val svn = 6
        val words = (1..4).map { buildCedWord(it, 71) }
        val wt5 = buildWt5Word(4, 1400, sf0.tow + 25)
        val cedBits = assembleCedBits(words[0], words[1], words[2], words[3], wt5)

        val mackSf1 = ByteArray(SubframeLayout.MACK_BYTES)
        val tag0 = computeTagMac(k2, sf1, null, svn, 1, NmaStatus.OPERATIONAL, cedBits)
        Bits.copy(tag0, 0, mackSf1, 0, chain.tagSizeBits)
        Bits.write(mackSf1, chain.tagSizeBits + 12, 4, 1L)
        writeMacseq(mackSf1, k2, svn, sf1, chain.tagSizeBits)

        fun runPartialMack(wt4Slot: Int, includeTag1InfoPage3: Boolean): OsnmaEngine {
            val engine = OsnmaEngine(
                merkleRoot = null,
                storedKey = k0.toStored(),
                config = OsnmaConfig.BASELINE.copy(iodNavDataLink = true)
            )
            // sf0: WT 1, 3, 5
            engine.feedPage(svn, sf0.addSeconds(21), buildWordPage(words[0]))
            engine.feedPage(svn, sf0.addSeconds(23), buildWordPage(words[2]))
            engine.feedPage(svn, sf0.addSeconds(25), buildWordPage(wt5))

            val hdr = operationalHeaderByte()
            val filler = ByteArray(16).also { Bits.write(it, 0, 6, 0L) }
            // Deliver ONLY MACK pages 0 and 1 (Tag 0 only -> tagInfoCutoff = gstTag + 5),
            // optionally also page 3 (Tag 1 Tag-Info at bits 96..111 -> tagInfoCutoff = gstTag + 9)
            val mackPages = if (includeTag1InfoPage3) setOf(0, 1, 3) else setOf(0, 1)
            val navWords = mapOf(0 to words[1], wt4Slot to words[3])
            for (p in 0 until SubframeLayout.PAGES) {
                val word = navWords[p]
                val hasMack = p in mackPages
                if (word == null && !hasMack) continue
                val h = if (hasMack && p == 0) hdr else if (hasMack) 0x01 else 0
                val slice = if (hasMack) mackSf1.copyOfRange(p * 4, p * 4 + 4) else ByteArray(4)
                engine.feedPage(
                    svn,
                    sf1.addSeconds(1 + 2 * p),
                    buildWordPage(word ?: filler, h, slice)
                )
            }
            feedKeySubframe(engine, svn, k2)
            engine.flushSubframe()
            return engine
        }

        // Tag 0 only (tagInfoCutoff = +5): WT 2 (+1..+3) & WT 4 at slot 1 (+3..+5) ACCEPTED
        val slot1Accepted = runPartialMack(wt4Slot = 1, includeTag1InfoPage3 = false)
        assertEquals(0, slot1Accepted.statistics.tagsFailed)
        assertEquals(1, slot1Accepted.statistics.tagsOkAdkd0)
        assertEquals(1, slot1Accepted.optimizationStatistics.iodForwardLinkedTags)

        // Tag 0 only (tagInfoCutoff = +5): WT 4 at slot 2 (+5..+7 > +5) REJECTED even though < +21
        val slot2Rejected = runPartialMack(wt4Slot = 2, includeTag1InfoPage3 = false)
        assertEquals(0, slot2Rejected.statistics.tagsFailed)
        assertEquals(0, slot2Rejected.statistics.tagsOkAdkd0)
        assertEquals(0, slot2Rejected.optimizationStatistics.iodForwardLinkedTags)

        // Adding page 3 (Tag 1 Tag-Info -> tagInfoCutoff = +9): slot 2 (+5..+7 <= +9) ACCEPTED,
        // while slot 4 (+9..+11 > +9) is still REJECTED
        val slot2WithP3 = runPartialMack(wt4Slot = 2, includeTag1InfoPage3 = true)
        assertEquals(0, slot2WithP3.statistics.tagsFailed)
        assertEquals(1, slot2WithP3.statistics.tagsOkAdkd0)
        assertEquals(1, slot2WithP3.optimizationStatistics.iodForwardLinkedTags)

        val slot4WithP3 = runPartialMack(wt4Slot = 4, includeTag1InfoPage3 = true)
        assertEquals(0, slot4WithP3.statistics.tagsFailed)
        assertEquals(0, slot4WithP3.statistics.tagsOkAdkd0)
        assertEquals(0, slot4WithP3.optimizationStatistics.iodForwardLinkedTags)
    }

    // ------------------------------------------------------------------------------------------
    // 3. Order-independent WT 5 linking, slice isolation, WT 5 fork, and mid-subframe cutover
    // ------------------------------------------------------------------------------------------

    @Test
    fun wt5_orderIndependentLinking_anchorsGstCompletedAndNeverLinksAcrossSubframes() {
        val sf0 = Gst(1400, 30)
        val sf1 = Gst(1400, 60)
        val sf2 = Gst(1400, 90)
        val svn = 12

        // Case 1: WT 5 arrives BEFORE WT 1..4 in sf1 -> deferred link, gstCompleted = max(wt5, iod)
        val store = NavDataStore(iodGrouping = true)
        store.feed(svn, sf0.addSeconds(1), buildCedWord(1, 10))
        store.feed(svn, sf0.addSeconds(3), buildCedWord(2, 10))
        store.feed(svn, sf0.addSeconds(5), buildCedWord(3, 10))
        // In sf1: WT 5 arrives at +1, then WT 4 (IOD 10) at +5 -> linked at max(+1, +5) = +5
        assertTrue(store.feed(svn, sf1.addSeconds(1), buildWt5Word(1, 1400, sf1.tow + 1)))
        assertEquals(0, store.wt5DeferredLinks)
        assertTrue(store.feed(svn, sf1.addSeconds(5), buildCedWord(4, 10)))
        assertEquals(1, store.wt5DeferredLinks)

        // pageEnd = sf1 + 5 + 2 = sf1 + 7: rejected at +5, accepted at +7
        assertNull(store.cedAndStatus(svn, sf0, cop = 1, forwardDeadline = sf1.addSeconds(5)))
        val linked1 = store.cedAndStatus(svn, sf0, cop = 1, forwardDeadline = sf1.addSeconds(7))
        assertNotNull(linked1)
        assertTrue(linked1!!.forwardLinked)

        // Case 2: Reverse order (WT 5 at sf1+9, out-of-order WT 4 at sf1+3) -> max(+9, +3) = +9
        val storeRev = NavDataStore(iodGrouping = true)
        storeRev.feed(svn, sf0.addSeconds(1), buildCedWord(1, 11))
        storeRev.feed(svn, sf0.addSeconds(3), buildCedWord(2, 11))
        storeRev.feed(svn, sf0.addSeconds(5), buildCedWord(3, 11))
        storeRev.feed(svn, sf1.addSeconds(9), buildWt5Word(1, 1400, sf1.tow + 9))
        storeRev.feed(svn, sf1.addSeconds(3), buildCedWord(4, 11))
        assertEquals(1, storeRev.wt5DeferredLinks)
        assertNull(storeRev.cedAndStatus(svn, sf0, cop = 1, forwardDeadline = sf1.addSeconds(9)))
        assertNotNull(
            storeRev.cedAndStatus(svn, sf0, cop = 1, forwardDeadline = sf1.addSeconds(11))
        )

        // Case 3: Buffered WT 5 from sf0 MUST NEVER link to WT 1..4 arriving in sf1
        val storeCross = NavDataStore(iodGrouping = true)
        storeCross.feed(svn, sf0.addSeconds(25), buildWt5Word(2, 1400, sf0.tow + 25))
        for (wt in 1..4) {
            storeCross.feed(svn, sf1.addSeconds(1 + 2 * wt), buildCedWord(wt, 20))
        }
        assertEquals(0, storeCross.wt5DeferredLinks)
        assertNull(storeCross.cedAndStatus(svn, sf1))

        // Case 4: Late out-of-order WT 1..4 from sf1 must NOT discard keptWt5 buffered for sf2
        val storeLate = NavDataStore(iodGrouping = true)
        storeLate.feed(svn, sf2.addSeconds(1), buildWt5Word(3, 1400, sf2.tow + 1))
        storeLate.feed(svn, sf1.addSeconds(21), buildCedWord(1, 30))
        assertEquals(0, storeLate.wt5DeferredLinks)
        for (wt in 1..4) {
            storeLate.feed(svn, sf2.addSeconds(1 + 2 * wt), buildCedWord(wt, 30))
        }
        assertEquals(1, storeLate.wt5DeferredLinks)
        assertNotNull(storeLate.cedAndStatus(svn, sf2))

        // Case 5: OsnmaEngine wires NavDataStore.wt5DeferredLinks into optimizationStatistics
        val engine = OsnmaEngine(
            merkleRoot = null,
            config = OsnmaConfig.BASELINE.copy(iodNavDataLink = true)
        )
        engine.feedPage(svn, sf0.addSeconds(1), buildWordPage(buildWt5Word(1, 1400, sf0.tow + 1)))
        assertEquals(0, engine.optimizationStatistics.wt5DeferredLinks)
        engine.feedPage(svn, sf0.addSeconds(3), buildWordPage(buildCedWord(2, 44)))
        assertEquals(1, engine.optimizationStatistics.wt5DeferredLinks)
    }

    @Test
    fun wt5_wnTowChangeWithSame67BitSlice_doesNotForkOrBumpGstCompleted() {
        val store = NavDataStore(iodGrouping = true)
        val svn = 15
        val sf0 = Gst(1400, 30)
        val sf1 = Gst(1400, 60)

        for (wt in 1..4) {
            store.feed(svn, sf0.addSeconds(1 + 2 * wt), buildCedWord(wt, 50))
        }
        store.feed(
            svn,
            sf0.addSeconds(11),
            buildWt5Word(payloadTag = 7, wn = 1400, tow = 41, spare = 1)
        )
        val initial = store.cedAndStatus(svn, sf0)!!

        // Next subframe: same 67-bit authenticated slice (payloadTag = 7), new WN/TOW/spare
        // arriving late at slot 12 (+25 -> pageEnd +27 > +21)
        store.feed(svn, sf1.addSeconds(1), buildCedWord(2, 50))
        store.feed(
            svn,
            sf1.addSeconds(25),
            buildWt5Word(payloadTag = 7, wn = 1401, tow = 85, spare = 0x5555)
        )

        // gstCompleted must NOT have bumped to sf1+25, so sf0 still passes deadline sf1+21
        val stillSf0 = store.cedAndStatus(svn, sf0, cop = 1, forwardDeadline = sf1.addSeconds(21))
        assertNotNull(stillSf0)
        assertFalse(stillSf0!!.forwardLinked)
        assertArrayEquals(initial.bits, stillSf0.bits)

        val sf1Nav = store.cedAndStatus(svn, sf1)
        assertNotNull(sf1Nav)
        assertEquals(0, sf1Nav!!.maxAge)
        assertArrayEquals(initial.bits, sf1Nav.bits)
    }

    @Test
    fun wt5_authenticatedSliceChange_forksBlockPreservesPriorAndSlowMacAndDropsCedCurrent() {
        // Part A: Unit test on NavDataStore including rollback of forward-linked block
        val store = NavDataStore(iodGrouping = true)
        val svn = 6
        val sf0 = Gst(1400, 30)
        val sf1 = Gst(1400, 60)

        val words = (1..4).map { buildCedWord(it, 50) }
        val wt5Old = buildWt5Word(payloadTag = 1, wn = 1400, tow = sf0.tow + 25)
        val wt5New = buildWt5Word(payloadTag = 2, wn = 1400, tow = sf1.tow + 25)
        val cedOld = assembleCedBits(words[0], words[1], words[2], words[3], wt5Old)
        val cedNew = assembleCedBits(words[0], words[1], words[2], words[3], wt5New)

        // sf0: only WT 1, 3, 5 (old)
        store.feed(svn, sf0.addSeconds(21), words[0])
        store.feed(svn, sf0.addSeconds(23), words[2])
        store.feed(svn, sf0.addSeconds(25), wt5Old)
        // sf1: WT 2 (+1) & WT 4 (+3) complete old block, then WT 5 changes at +25 -> forks!
        store.feed(svn, sf1.addSeconds(1), words[1])
        store.feed(svn, sf1.addSeconds(3), words[3])
        store.feed(svn, sf1.addSeconds(21), words[0])
        store.feed(svn, sf1.addSeconds(23), words[2])
        store.feed(svn, sf1.addSeconds(25), wt5New)

        // Prior block is rolled back and preserved for sf0 (forward-linked from sf1+3)
        val priorForSf0 = store.cedAndStatus(
            svn, sf0, cop = 1, forwardDeadline = sf1.addSeconds(21)
        )
        assertNotNull(priorForSf0)
        assertTrue(priorForSf0!!.forwardLinked)
        assertArrayEquals(cedOld, priorForSf0.bits)

        // Forked block is selected for sf1
        val forkedForSf1 = store.cedAndStatus(svn, sf1)
        assertNotNull(forkedForSf1)
        assertEquals(0, forkedForSf1!!.maxAge)
        assertArrayEquals(cedNew, forkedForSf1.bits)

        // Part B: End-to-end OsnmaEngine with ADKD 0 + Slow MAC (ADKD 12) across WT 5 fork
        val chain = standardChain(keySizeBytes = 16, tagSizeBits = 40, macLookupTable = 33)
        val sfBase = Gst(1400, 30) // sf1: old WT 5 (payloadTag = 1)
        val sfTag1 = sfBase.addSubframes(1) // sf2 (msg=0): ADKD 0 (Tag0) + ADKD 12 (Tag4, F12S)
        val sfKey1 = sfBase.addSubframes(2) // sf3: K(sf3) verifies sfTag1 ADKD 0
        val sfFork = sfBase.addSubframes(3) // sf4: same IOD 50, new WT 5 (payloadTag = 2)
        val sfTag2 = sfBase.addSubframes(4) // sf5: ADKD 0 (Tag0) for forked CED
        val sfKey2 = sfBase.addSubframes(5) // sf6: K(sf6) verifies sfTag2 ADKD 0
        val sfSlowKey = sfTag1.addSubframes(11) // sf13 = sfTag1 + 330 s: verifies sfTag1 ADKD 12

        val kSlow = TeslaKey(Bits.fromHex("55AA112233445566778899AABBCCDDEE"), chain, sfSlowKey)
        val kKey2 = kSlow.derive(sfSlowKey.subframesSince(sfKey2))
        val kKey1 = kSlow.derive(sfSlowKey.subframesSince(sfKey1))
        val kStart = kSlow.derive(sfSlowKey.subframesSince(sfBase))

        val engine = OsnmaEngine(
            merkleRoot = null,
            storedKey = kStart.toStored(),
            config = OsnmaConfig.BASELINE.copy(iodNavDataLink = true)
        )

        // sf1: complete CED with old WT 5
        engine.feedPage(svn, sfBase.addSeconds(1), buildWordPage(words[1]))
        engine.feedPage(svn, sfBase.addSeconds(3), buildWordPage(words[3]))
        engine.feedPage(svn, sfBase.addSeconds(21), buildWordPage(words[0]))
        engine.feedPage(svn, sfBase.addSeconds(23), buildWordPage(words[2]))
        engine.feedPage(svn, sfBase.addSeconds(25), buildWordPage(wt5Old))

        // sf2 (msg=0): Tag 0 (ADKD 0, ctr=1, key=kKey1) + Tag 4 (F12S, ADKD 12, ctr=5, key=kSlow)
        val step = chain.tagSizeBits + 16
        val mackSf2 = ByteArray(SubframeLayout.MACK_BYTES)
        val adkd0Tag = computeTagMac(kKey1, sfTag1, null, svn, 1, NmaStatus.OPERATIONAL, cedOld)
        Bits.copy(adkd0Tag, 0, mackSf2, 0, chain.tagSizeBits)
        Bits.write(mackSf2, chain.tagSizeBits + 12, 4, 1L)
        val slowOffset = 4 * step
        val slowTag = computeTagMac(kSlow, sfTag1, svn, svn, 5, NmaStatus.OPERATIONAL, cedOld)
        Bits.copy(slowTag, 0, mackSf2, slowOffset, chain.tagSizeBits)
        Bits.write(mackSf2, slowOffset + chain.tagSizeBits, 8, svn.toLong())
        Bits.write(mackSf2, slowOffset + chain.tagSizeBits + 8, 4, 12L) // ADKD 12
        Bits.write(mackSf2, slowOffset + chain.tagSizeBits + 12, 4, 1L) // COP = 1
        writeMacseq(mackSf2, kKey1, svn, sfTag1, chain.tagSizeBits, usedSlots = setOf(4))
        feedFullMackSubframe(engine, svn, sfTag1, mackSf2)

        // sf3: K(sf3) authenticates old CED via ADKD 0
        feedKeySubframe(engine, svn, kKey1)
        val satBeforeFork = engine.status().satellites.first { it.svn == svn }
        assertTrue(satBeforeFork.cedCurrent)
        assertTrue(satBeforeFork.cedAuthenticated)
        assertEquals(1, engine.statistics.tagsOkAdkd0)

        // sf4: same IOD 50, WT 5 authenticated slice changes -> cedCurrent drops immediately
        engine.feedPage(svn, sfFork.addSeconds(1), buildWordPage(words[1]))
        engine.feedPage(svn, sfFork.addSeconds(3), buildWordPage(words[3]))
        engine.feedPage(svn, sfFork.addSeconds(21), buildWordPage(words[0]))
        engine.feedPage(svn, sfFork.addSeconds(23), buildWordPage(words[2]))
        engine.feedPage(svn, sfFork.addSeconds(25), buildWordPage(wt5New))
        val satAfterFork = engine.status().satellites.first { it.svn == svn }
        assertFalse("cedCurrent must drop after WT 5 fork", satAfterFork.cedCurrent)
        assertFalse(satAfterFork.cedAuthenticated)

        // sf5 + sf6: ADKD 0 authenticates forked CED -> cedCurrent restored
        val mackSf5 = ByteArray(SubframeLayout.MACK_BYTES)
        val forkTag = computeTagMac(kKey2, sfTag2, null, svn, 1, NmaStatus.OPERATIONAL, cedNew)
        Bits.copy(forkTag, 0, mackSf5, 0, chain.tagSizeBits)
        Bits.write(mackSf5, chain.tagSizeBits + 12, 4, 1L)
        writeMacseq(mackSf5, kKey2, svn, sfTag2, chain.tagSizeBits)
        feedFullMackSubframe(engine, svn, sfTag2, mackSf5)
        feedKeySubframe(engine, svn, kKey2)
        val satForkAuthed = engine.status().satellites.first { it.svn == svn }
        assertTrue(satForkAuthed.cedCurrent)
        assertTrue(satForkAuthed.cedAuthenticated)

        // sf13: K(sf13) arrives -> Slow MAC tag from sf2 verifies against preserved pre-fork block
        feedKeySubframe(engine, svn, kSlow)
        engine.flushSubframe()
        assertEquals(0, engine.statistics.tagsFailed)
        assertEquals(1, engine.statistics.tagsOkAdkd12)
        assertEquals(2, engine.statistics.tagsOkAdkd0)

        // Delayed Slow MAC over pre-fork cedOld must not clobber newer authenticated cedNew
        val satAfterSlowMac = engine.status().satellites.first { it.svn == svn }
        assertTrue(satAfterSlowMac.cedCurrent)
        assertTrue(satAfterSlowMac.cedAuthenticated)
        assertTrue(satAfterSlowMac.cedAuthBits >= 40)
    }

    @Test
    fun midSubframeIodCutover_marksAmbiguousRefusesWt5AndTieBreaksDeterministically() {
        val store = NavDataStore(iodGrouping = true)
        val svn = 18
        val sf0 = Gst(1400, 30)
        val sf1 = Gst(1400, 60)
        val sf2 = Gst(1400, 90)

        val oldWords = (1..4).map { buildCedWord(it, 10) }
        val newWords = (1..4).map { buildCedWord(it, 11) }
        val wt5Old = buildWt5Word(payloadTag = 1, wn = 1400, tow = sf0.tow + 25)
        val wt5Ambiguous = buildWt5Word(payloadTag = 99, wn = 1400, tow = sf1.tow + 25)
        val wt5New = buildWt5Word(payloadTag = 2, wn = 1400, tow = sf2.tow + 5)

        // sf0: complete IOD 10
        store.feed(svn, sf0.addSeconds(1), oldWords[1])
        store.feed(svn, sf0.addSeconds(3), oldWords[3])
        store.feed(svn, sf0.addSeconds(21), oldWords[0])
        store.feed(svn, sf0.addSeconds(23), oldWords[2])
        store.feed(svn, sf0.addSeconds(25), wt5Old)

        // sf1: mid-subframe cutover from IOD 10 (slots 0..1) to IOD 11 (slots 10..11)
        assertTrue(store.feed(svn, sf1.addSeconds(1), oldWords[1]))
        assertTrue(store.feed(svn, sf1.addSeconds(3), oldWords[3]))
        assertTrue(store.feed(svn, sf1.addSeconds(21), newWords[0]))
        assertTrue(store.feed(svn, sf1.addSeconds(23), newWords[2]))
        // WT 5 in ambiguous subframe MUST be refused (attached to neither IOD 10 nor IOD 11)
        assertFalse(store.feed(svn, sf1.addSeconds(25), wt5Ambiguous))

        // Before sf2 arrives: cop >= 2 selects pre-existing IOD 10 (uncorrupted by wt5Ambiguous)
        val cop2Before = store.cedAndStatus(svn, sf1, cop = 2, forwardDeadline = null)
        assertNotNull(cop2Before)
        assertEquals(10, readIodFromCed(cop2Before!!.bits, 1))
        assertArrayEquals(
            assembleCedBits(oldWords[0], oldWords[1], oldWords[2], oldWords[3], wt5Old),
            cop2Before.bits
        )
        // cop == 1 selects new IOD 11, which is incomplete -> null
        assertNull(store.cedAndStatus(svn, sf1, cop = 1, forwardDeadline = null))

        // In sf2: WT 2, WT 4 (IOD 11) and WT 5 complete IOD 11 before forwardDeadline
        assertTrue(store.feed(svn, sf2.addSeconds(1), newWords[1]))
        assertTrue(store.feed(svn, sf2.addSeconds(3), newWords[3]))
        assertTrue(store.feed(svn, sf2.addSeconds(5), wt5New))

        val deadline = sf2.addSeconds(21)
        // Deterministic tie-break: cop >= 2 picks pre-existing IOD 10; cop == 1 picks new IOD 11
        val cop2After = store.cedAndStatus(svn, sf1, cop = 2, forwardDeadline = deadline)
        assertNotNull(cop2After)
        assertEquals(10, readIodFromCed(cop2After!!.bits, 1))
        assertFalse(cop2After.forwardLinked)

        val cop1After = store.cedAndStatus(svn, sf1, cop = 1, forwardDeadline = deadline)
        assertNotNull(cop1After)
        assertEquals(11, readIodFromCed(cop1After!!.bits, 1))
        assertTrue(cop1After.forwardLinked)
        assertArrayEquals(
            assembleCedBits(newWords[0], newWords[1], newWords[2], newWords[3], wt5New),
            cop1After.bits
        )
    }

    // ------------------------------------------------------------------------------------------
    // 4. 4-hour wraparound, Slow MAC 330 s budget, COP, depthSubframes, #907 direct, cedCurrent
    // ------------------------------------------------------------------------------------------

    @Test
    fun iodWraparoundGuard_over4HoursStartsFreshBlockAndNearGstZeroSafe() {
        val svn = 20
        // Large depth so pruning doesn't mask the 4-hour wraparound guard
        val store = NavDataStore(depthSubframes = 600, iodGrouping = true)
        val sf0 = Gst(1400, 0)
        for (wt in 1..4) {
            store.feed(svn, sf0.addSeconds(1 + 2 * wt), buildCedWord(wt, 42, salt = 1))
        }
        val initialLastGst = sf0.addSeconds(25)
        store.feed(svn, initialLastGst, buildWt5Word(1, 1400, 25))
        assertNotNull(store.cedAndStatus(svn, sf0))

        // Exactly 14,400 s after b.lastUpdatedGst: still within guard -> updates existing block
        val exact4hGst = initialLastGst.addSeconds(14_400L)
        store.feed(svn, exact4hGst, buildCedWord(2, 42, salt = 1))
        assertNotNull(store.cedAndStatus(svn, exact4hGst.subframe()))

        // Exactly 14,401 s after b.lastUpdatedGst: starts a fresh block, NOT mixed with old block
        val over4hGst = exact4hGst.addSeconds(14_401L)
        store.feed(svn, over4hGst, buildCedWord(2, 42, salt = 2))
        assertNull(store.cedAndStatus(svn, over4hGst.subframe()))
        assertNotNull(store.cedAndStatus(svn, exact4hGst.subframe()))

        // Near Gst(0, 0): subtracting depthSubframes and WT 5 fork + rollback must never throw
        val zeroStore = NavDataStore(depthSubframes = 30, iodGrouping = true)
        val zeroSf = Gst(0, 0)
        val nextZeroSf = Gst(0, 30)
        val zeroWords = (1..4).map { buildCedWord(it, 5) }
        val wt5ZeroV1 = buildWt5Word(1, 0, 25)
        val wt5ZeroV2 = buildWt5Word(2, 0, 27)
        val wt5NextV3 = buildWt5Word(3, 0, 55)
        val cedZeroV2 = assembleCedBits(
            zeroWords[0], zeroWords[1], zeroWords[2], zeroWords[3], wt5ZeroV2
        )
        val cedNextV3 = assembleCedBits(
            zeroWords[0], zeroWords[1], zeroWords[2], zeroWords[3], wt5NextV3
        )

        for (wt in 1..4) {
            assertTrue(zeroStore.feed(1, zeroSf.addSeconds(1 + 2 * wt), zeroWords[wt - 1]))
        }
        assertTrue(zeroStore.feed(1, zeroSf.addSeconds(25), wt5ZeroV1))
        // Fork WT 5 at Gst(0, 0) (same-subframe fork)
        assertTrue(zeroStore.feed(1, zeroSf.addSeconds(27), wt5ZeroV2))
        val zeroAfterSameSfFork = zeroStore.cedAndStatus(1, zeroSf)
        assertNotNull(zeroAfterSameSfFork)
        assertArrayEquals(cedZeroV2, zeroAfterSameSfFork!!.bits)

        // Fork WT 5 at Gst(0, 30) where b.firstSubframe (0) < subframe (30), exercising
        // rollbackBlockFrom near GST 0 without throwing Negative GST
        assertTrue(zeroStore.feed(1, nextZeroSf.addSeconds(1), zeroWords[1]))
        assertTrue(zeroStore.feed(1, nextZeroSf.addSeconds(25), wt5NextV3))

        val preForkAtZero = zeroStore.cedAndStatus(1, zeroSf)
        assertNotNull(preForkAtZero)
        assertArrayEquals(cedZeroV2, preForkAtZero!!.bits)

        val forkedAtThirty = zeroStore.cedAndStatus(1, nextZeroSf)
        assertNotNull(forkedAtThirty)
        assertArrayEquals(cedNextV3, forkedAtThirty!!.bits)
    }

    @Test
    fun slowMac_obeys330sSyncBudgetAndNeverForwardLinksLaterSubframes() {
        val chain = standardChain(keySizeBytes = 16, tagSizeBits = 40, macLookupTable = 33)
        val svn = 6
        val sfNav = Gst(1400, 30)
        val sfSlowMac = sfNav.addSubframes(1) // gstTag (msg = 0 -> index 4 is F12S)
        val sfNext = sfSlowMac.addSubframes(1) // SF_{j+1}: must NEVER forward-link sfSlowMac!
        val sfKey = sfSlowMac.addSubframes(11) // +330 s: Slow MAC tagKey

        val kSlow = TeslaKey(Bits.fromHex("0F1E2D3C4B5A69788796A5B4C3D2E1F0"), chain, sfKey)
        val kMacseq = kSlow.derive(10) // Key of sfSlowMac + 30 s
        val kStart = kSlow.derive(12)

        val words = (1..4).map { buildCedWord(it, 90) }
        val wt5 = buildWt5Word(5, 1400, sfNav.tow + 25)
        val cedBits = assembleCedBits(words[0], words[1], words[2], words[3], wt5)

        val step = chain.tagSizeBits + 16
        val mack = ByteArray(SubframeLayout.MACK_BYTES)
        Bits.write(mack, chain.tagSizeBits + 12, 4, 1L) // Non-dummy Tag 0 COP
        val slowOffset = 4 * step // F12S
        val slowTag = computeTagMac(kSlow, sfSlowMac, svn, svn, 5, NmaStatus.OPERATIONAL, cedBits)
        Bits.copy(slowTag, 0, mack, slowOffset, chain.tagSizeBits)
        Bits.write(mack, slowOffset + chain.tagSizeBits, 8, svn.toLong())
        Bits.write(mack, slowOffset + chain.tagSizeBits + 8, 4, 12L)
        Bits.write(mack, slowOffset + chain.tagSizeBits + 12, 4, 1L)
        writeMacseq(mack, kMacseq, svn, sfSlowMac, chain.tagSizeBits, usedSlots = setOf(4))

        fun runSlowMacCase(
            navWords: Map<Int, ByteArray>,
            tagSubframeWords: Map<Int, ByteArray>,
            nextSubframeWords: Map<Int, ByteArray>,
            sync: TimeSync = TimeSync.SLOW_MAC_ONLY
        ): OsnmaEngine {
            val engine = OsnmaEngine(
                merkleRoot = null,
                storedKey = kStart.toStored(),
                timeSync = sync,
                config = OsnmaConfig.BASELINE.copy(iodNavDataLink = true)
            )
            navWords.forEach { (slot, w) ->
                engine.feedPage(svn, sfNav.addSeconds(1 + 2 * slot), buildWordPage(w))
            }
            feedFullMackSubframe(engine, svn, sfSlowMac, mack, pageWords = tagSubframeWords)
            nextSubframeWords.forEach { (slot, w) ->
                engine.feedPage(svn, sfNext.addSeconds(1 + 2 * slot), buildWordPage(w))
            }
            feedKeySubframe(engine, svn, kSlow)
            engine.flushSubframe()
            return engine
        }

        // Case A: WT 2 & WT 4 at slots 0..1 of sfSlowMac (pageEnd +5 <= +21 = keyStart - 330 s)
        val allowed = runSlowMacCase(
            navWords = mapOf(10 to words[0], 11 to words[2], 12 to wt5),
            tagSubframeWords = mapOf(0 to words[1], 1 to words[3]),
            nextSubframeWords = emptyMap()
        )
        assertEquals(0, allowed.statistics.tagsFailed)
        assertEquals(1, allowed.statistics.tagsOkAdkd12)
        assertEquals(1, allowed.optimizationStatistics.iodForwardLinkedTags)

        // Case B: WT 1 arrives at slot 10 of sfSlowMac (pageEnd +23 > +21 = keyStart - 330 s)
        val lateInTagSf = runSlowMacCase(
            navWords = mapOf(0 to words[1], 1 to words[3], 11 to words[2], 12 to wt5),
            tagSubframeWords = mapOf(10 to words[0]),
            nextSubframeWords = emptyMap()
        )
        assertEquals(0, lateInTagSf.statistics.tagsFailed)
        assertEquals(0, lateInTagSf.statistics.tagsOkAdkd12)
        assertEquals(0, lateInTagSf.optimizationStatistics.iodForwardLinkedTags)

        // Case C: Missing WT 2 & WT 4 arrive in sfNext (SF_{j+1}, 300 s before key) -> REJECTED
        // even under TimeSync.FULL
        for (sync in listOf(TimeSync.SLOW_MAC_ONLY, TimeSync.FULL)) {
            val fromNextSf = runSlowMacCase(
                navWords = mapOf(10 to words[0], 11 to words[2], 12 to wt5),
                tagSubframeWords = emptyMap(),
                nextSubframeWords = mapOf(0 to words[1], 1 to words[3]),
                sync = sync
            )
            assertEquals(0, fromNextSf.statistics.tagsFailed)
            assertEquals(0, fromNextSf.statistics.tagsOkAdkd12)
            assertEquals(0, fromNextSf.optimizationStatistics.iodForwardLinkedTags)
        }

        // Case D: IOD transition after sfNav (sfNext switches to IOD 91) preserves IOD 90 block
        // so sfSlowMac's Slow MAC tag for sfNav still verifies cleanly 330 s later
        val newIodWords = (1..4).map { buildCedWord(it, 91) }
        val acrossIodChange = runSlowMacCase(
            navWords = mapOf(
                0 to words[1], 1 to words[3], 10 to words[0], 11 to words[2], 12 to wt5
            ),
            tagSubframeWords = emptyMap(),
            nextSubframeWords = mapOf(
                0 to newIodWords[1], 1 to newIodWords[3],
                10 to newIodWords[0], 11 to newIodWords[2],
                12 to buildWt5Word(5, 1400, sfNext.tow + 25)
            ),
            sync = TimeSync.SLOW_MAC_ONLY
        )
        assertEquals(0, acrossIodChange.statistics.tagsFailed)
        assertEquals(1, acrossIodChange.statistics.tagsOkAdkd12)
        assertEquals(0, acrossIodChange.optimizationStatistics.iodForwardLinkedTags)
    }

    @Test
    fun copSoundness_staleWt5AndMissingIodRejectedForCop1_saturatedCop15Works() {
        val svn = 24
        val sf0 = Gst(1400, 30)
        val sf1 = Gst(1400, 60)

        // A) COP = 1 rejects stale WT 5 from gstNav - 1 even when WT 1..4 refreshed in gstNav
        val storeA = NavDataStore(iodGrouping = true)
        for (wt in 1..4) storeA.feed(svn, sf0.addSeconds(1 + 2 * wt), buildCedWord(wt, 77))
        storeA.feed(svn, sf0.addSeconds(25), buildWt5Word(1, 1400, sf0.tow + 25))
        for (wt in 1..4) storeA.feed(svn, sf1.addSeconds(1 + 2 * wt), buildCedWord(wt, 77))
        // WT 5 missed in sf1
        val navStaleWt5 = storeA.cedAndStatus(svn, sf1, cop = 1, forwardDeadline = null)
        assertNotNull(navStaleWt5)
        assertEquals(1, navStaleWt5!!.maxAge)
        assertTrue("maxAge + 1 must exceed cop = 1", navStaleWt5.maxAge + 1 > 1)
        assertTrue("maxAge + 1 must satisfy cop = 2", navStaleWt5.maxAge + 1 <= 2)

        // B) COP = 1 rejects when IODnav was not seen in gstNav
        val storeB = NavDataStore(iodGrouping = true)
        for (wt in 1..4) storeB.feed(svn, sf0.addSeconds(1 + 2 * wt), buildCedWord(wt, 77))
        storeB.feed(svn, sf0.addSeconds(25), buildWt5Word(1, 1400, sf0.tow + 25))
        val navNotInSf1 = storeB.cedAndStatus(svn, sf1, cop = 1, forwardDeadline = null)
        assertNotNull(navNotInSf1)
        assertEquals(1, navNotInSf1!!.maxAge)
        assertTrue(navNotInSf1.maxAge + 1 > 1)

        // C) Saturated COP = 15 works when WT 2 was last seen 20 subframes ago under active IOD
        val storeC = NavDataStore(iodGrouping = true)
        val baseC = NavDataStore(iodGrouping = false)
        for (wt in 1..4) {
            storeC.feed(svn, sf0.addSeconds(1 + 2 * wt), buildCedWord(wt, 77))
            baseC.feed(svn, sf0.addSeconds(1 + 2 * wt), buildCedWord(wt, 77))
        }
        storeC.feed(svn, sf0.addSeconds(25), buildWt5Word(1, 1400, sf0.tow + 25))
        baseC.feed(svn, sf0.addSeconds(25), buildWt5Word(1, 1400, sf0.tow + 25))

        for (step in 1..20) {
            val sf = sf0.addSubframes(step)
            for (wt in listOf(1, 3, 4)) {
                storeC.feed(svn, sf.addSeconds(1 + 2 * wt), buildCedWord(wt, 77))
                baseC.feed(svn, sf.addSeconds(1 + 2 * wt), buildCedWord(wt, 77))
            }
            storeC.feed(svn, sf.addSeconds(25), buildWt5Word(1, 1400, sf.tow + 25))
            baseC.feed(svn, sf.addSeconds(25), buildWt5Word(1, 1400, sf.tow + 25))
        }
        val sf20 = sf0.addSubframes(20)
        val groupedSat = storeC.cedAndStatus(svn, sf20, cop = 15, forwardDeadline = null)
        assertNotNull(groupedSat)
        assertEquals(0, groupedSat!!.maxAge)
        assertTrue(groupedSat.maxAge + 1 <= 15)

        // Baseline counts WT 2's age as 20 > 15
        val baseSat = baseC.cedAndStatus(svn, sf20)
        assertNotNull(baseSat)
        assertEquals(20, baseSat!!.maxAge)
        assertTrue(baseSat.maxAge + 1 > 15)
    }

    @Test
    fun depthSubframesPruning_keepsActiveBlockPast30SubframesAndPrunesInactive() {
        val store = NavDataStore(depthSubframes = 30, iodGrouping = true)
        val sf0 = Gst(1400, 30)

        // SVN 1: inactive IOD 10 at sf0, then switches to IOD 11 from sf5..sf35
        for (wt in 1..4) store.feed(1, sf0.addSeconds(1 + 2 * wt), buildCedWord(wt, 10))
        store.feed(1, sf0.addSeconds(25), buildWt5Word(1, 1400, sf0.tow + 25))

        // SVN 2: active IOD 20 complete at sf0, then ONLY WT 1 & WT 5 refreshed through sf35
        for (wt in 1..4) store.feed(2, sf0.addSeconds(1 + 2 * wt), buildCedWord(wt, 20))
        store.feed(2, sf0.addSeconds(25), buildWt5Word(1, 1400, sf0.tow + 25))

        for (step in 1..35) {
            val sf = sf0.addSubframes(step)
            store.feed(2, sf.addSeconds(21), buildCedWord(1, 20))
            store.feed(2, sf.addSeconds(25), buildWt5Word(1, 1400, sf.tow + 25))
            if (step >= 5) {
                for (wt in 1..4) store.feed(1, sf.addSeconds(1 + 2 * wt), buildCedWord(wt, 11))
                store.feed(1, sf.addSeconds(25), buildWt5Word(1, 1400, sf.tow + 25))
            }
        }

        val sf35 = sf0.addSubframes(35)
        // Active block on SVN 2 stays alive and complete past 30 subframes
        val activeNav = store.cedAndStatus(2, sf35)
        assertNotNull(activeNav)
        assertEquals(0, activeNav!!.maxAge)
        assertEquals(20, readIodFromCed(activeNav.bits, 2))

        // Inactive IOD 10 on SVN 1 (lastUpdated = sf0 < sf35 - 30 = sf5) is pruned
        assertNull(store.cedAndStatus(1, sf0))
        assertNotNull(store.cedAndStatus(1, sf35))
    }

    @Test
    fun directFalseProtection_907CompatibilityOnGroupedAndBaselineStores() {
        val sf0 = Gst(1400, 30)
        val sf1 = Gst(1400, 60)
        val sf2 = Gst(1400, 90)

        for (grouped in listOf(true, false)) {
            val store = NavDataStore(iodGrouping = grouped)
            val svn = 30
            val wt1Direct = buildCedWord(1, 88, salt = 1)
            val wt1IndirectDiff = buildCedWord(1, 88, salt = 2)
            val wt2Indirect = buildCedWord(2, 88, salt = 1)
            val wt2DirectUpgrade = buildCedWord(2, 88, salt = 3)
            val wt3Direct = buildCedWord(3, 88, salt = 1)
            val wt4Direct = buildCedWord(4, 88, salt = 1)
            val wt5Direct = buildWt5Word(1, 1400, sf1.tow + 25)
            val wt5IndirectDiff = buildWt5Word(9, 1400, sf1.tow + 25)

            assertTrue(store.feed(svn, sf1.addSeconds(21), wt1Direct, direct = true))
            assertEquals(88, store.directCedIod(svn, sf1))

            // direct = false cannot overwrite direct WT 1 with a different slice
            assertFalse(store.feed(svn, sf1.addSeconds(21), wt1IndirectDiff, direct = false))
            // direct = false cannot write into a stale subframe earlier than latest reception
            assertFalse(store.feed(svn, sf0.addSeconds(21), wt1Direct, direct = false))

            // direct = false can fill a missing word (WT 2) and does NOT set directCedIod for sf2
            assertTrue(store.feed(svn, sf1.addSeconds(1), wt2Indirect, direct = false))
            assertTrue(store.feed(svn, sf1.addSeconds(23), wt3Direct, direct = true))
            assertTrue(store.feed(svn, sf1.addSeconds(3), wt4Direct, direct = true))
            assertTrue(store.feed(svn, sf1.addSeconds(25), wt5Direct, direct = true))

            val withIndirectWt2 = store.cedAndStatus(svn, sf1)
            assertNotNull(withIndirectWt2)
            assertArrayEquals(
                assembleCedBits(wt1Direct, wt2Indirect, wt3Direct, wt4Direct, wt5Direct),
                withIndirectWt2!!.bits
            )

            // direct = false WT 5 with changed slice cannot overwrite/fork direct WT 5
            assertFalse(store.feed(svn, sf1.addSeconds(27), wt5IndirectDiff, direct = false))

            // Later direct = true WT 2 upgrades and overwrites indirect WT 2
            assertTrue(store.feed(svn, sf1.addSeconds(1), wt2DirectUpgrade, direct = true))
            val upgraded = store.cedAndStatus(svn, sf1)!!
            assertArrayEquals(
                assembleCedBits(wt1Direct, wt2DirectUpgrade, wt3Direct, wt4Direct, wt5Direct),
                upgraded.bits
            )

            // directCedIod retains sf1 even after sf2 arrives with a new IOD
            assertTrue(store.feed(svn, sf2.addSeconds(1), buildCedWord(2, 89), direct = true))
            assertEquals(88, store.directCedIod(svn, sf1))
            assertEquals(89, store.directCedIod(svn, sf2))

            // #907 parity case 1: unseen IOD in older subframe is rejected when direct = false
            val store1 = NavDataStore(iodGrouping = grouped)
            assertTrue(store1.feed(svn, sf1.addSeconds(21), buildCedWord(1, 89), direct = true))
            assertFalse(store1.feed(svn, sf0.addSeconds(21), buildCedWord(1, 88), direct = false))

            // #907 parity case 2: absent word type in older block is rejected when direct = false
            val store2 = NavDataStore(iodGrouping = grouped)
            assertTrue(store2.feed(svn, sf0.addSeconds(21), buildCedWord(1, 88), direct = true))
            for (wt in 1..4) {
                assertTrue(
                    store2.feed(svn, sf1.addSeconds(1 + 2 * wt), buildCedWord(wt, 89), direct = true)
                )
            }
            assertFalse(store2.feed(svn, sf0.addSeconds(1), buildCedWord(2, 88), direct = false))

            // #907 parity case 3: stale direct = false WT 5 is rejected
            val store3 = NavDataStore(iodGrouping = grouped)
            for (wt in 1..4) {
                assertTrue(
                    store3.feed(svn, sf1.addSeconds(1 + 2 * wt), buildCedWord(wt, 89), direct = true)
                )
            }
            assertTrue(
                store3.feed(
                    svn, sf1.addSeconds(25), buildWt5Word(1, 1400, sf1.tow + 25), direct = true
                )
            )
            assertFalse(
                store3.feed(
                    svn, sf0.addSeconds(25), buildWt5Word(1, 1400, sf0.tow + 25), direct = false
                )
            )

            // #907 parity case 4: conflicting-IOD direct = false word in same subframe is rejected
            // and subsequent direct WT 5 still attaches to IOD 88 (not dropped as AMBIGUOUS_IOD)
            val store4 = NavDataStore(iodGrouping = grouped)
            assertTrue(store4.feed(svn, sf1.addSeconds(21), buildCedWord(1, 88), direct = true))
            assertFalse(store4.feed(svn, sf1.addSeconds(1), buildCedWord(2, 87), direct = false))
            assertTrue(
                store4.feed(
                    svn, sf1.addSeconds(25), buildWt5Word(1, 1400, sf1.tow + 25), direct = true
                )
            )
            assertTrue(store4.feed(svn, sf1.addSeconds(1), buildCedWord(2, 88), direct = true))
            assertTrue(store4.feed(svn, sf1.addSeconds(23), buildCedWord(3, 88), direct = true))
            assertTrue(store4.feed(svn, sf1.addSeconds(3), buildCedWord(4, 88), direct = true))
            val nav4 = store4.cedAndStatus(svn, sf1)
            assertNotNull(nav4)
            assertEquals(88, readIodFromCed(nav4!!.bits, 1))
            assertEquals(88, readIodFromCed(nav4.bits, 2))
        }
    }

    @Test
    fun cedCurrentTransitions_staysTrueOnPartialSameIodAndDropsOnIncompleteNewIod() {
        val chain = standardChain()
        val svn = 6
        val sf0 = Gst(1400, 30)
        val sf1 = Gst(1400, 60)
        val sf2 = Gst(1400, 90)
        val sf3 = Gst(1400, 120)
        val sf4 = Gst(1400, 150)
        val sf5 = Gst(1400, 180)
        val sf6 = Gst(1400, 210)

        val k6 = TeslaKey(Bits.fromHex("AABBCCDDEEFF00112233445566778899"), chain, sf6)
        val k2 = k6.derive(4)
        val k0 = k6.derive(6)

        val iod50 = (1..4).map { buildCedWord(it, 50) }
        val iod51 = (1..4).map { buildCedWord(it, 51) }
        val wt5Sf0 = buildWt5Word(1, 1400, sf0.tow + 25)
        val wt5Sf4 = buildWt5Word(1, 1400, sf4.tow + 25)
        val ced50 = assembleCedBits(iod50[0], iod50[1], iod50[2], iod50[3], wt5Sf0)
        val ced51 = assembleCedBits(iod51[0], iod51[1], iod51[2], iod51[3], wt5Sf4)

        val engine = OsnmaEngine(
            merkleRoot = null,
            storedKey = k0.toStored(),
            config = OsnmaConfig.BASELINE.copy(iodNavDataLink = true)
        )

        // sf0: complete IOD 50; sf1: Tag0; sf2: key k2 -> authenticated & cedCurrent == true
        engine.feedPage(svn, sf0.addSeconds(1), buildWordPage(iod50[1]))
        engine.feedPage(svn, sf0.addSeconds(3), buildWordPage(iod50[3]))
        engine.feedPage(svn, sf0.addSeconds(21), buildWordPage(iod50[0]))
        engine.feedPage(svn, sf0.addSeconds(23), buildWordPage(iod50[2]))
        engine.feedPage(svn, sf0.addSeconds(25), buildWordPage(wt5Sf0))

        val mackSf1 = ByteArray(SubframeLayout.MACK_BYTES)
        Bits.copy(
            computeTagMac(k2, sf1, null, svn, 1, NmaStatus.OPERATIONAL, ced50),
            0, mackSf1, 0, chain.tagSizeBits
        )
        Bits.write(mackSf1, chain.tagSizeBits + 12, 4, 1L)
        writeMacseq(mackSf1, k2, svn, sf1, chain.tagSizeBits)
        feedFullMackSubframe(engine, svn, sf1, mackSf1)
        feedKeySubframe(engine, svn, k2)

        val authed50 = engine.status().satellites.first { it.svn == svn }
        assertTrue(authed50.cedCurrent)
        assertTrue(authed50.cedAuthenticated)

        // sf3: partial subframe of SAME IOD 50 (only WT 2) -> cedCurrent stays true
        engine.feedPage(svn, sf3.addSeconds(1), buildWordPage(iod50[1]))
        val partialSame = engine.status().satellites.first { it.svn == svn }
        assertTrue("cedCurrent must stay true on partial same IOD", partialSame.cedCurrent)
        assertTrue(partialSame.cedAuthenticated)

        // sf4: new incomplete IOD 51 starts arriving (WT 2 only) -> cedCurrent drops immediately
        engine.feedPage(svn, sf4.addSeconds(1), buildWordPage(iod51[1]))
        val incompleteNew = engine.status().satellites.first { it.svn == svn }
        assertFalse("cedCurrent must drop on incomplete new IOD", incompleteNew.cedCurrent)
        assertFalse(incompleteNew.cedAuthenticated)

        // Complete IOD 51 in sf4, tag in sf5, key k6 in sf6 -> cedCurrent becomes true again
        engine.feedPage(svn, sf4.addSeconds(3), buildWordPage(iod51[3]))
        engine.feedPage(svn, sf4.addSeconds(21), buildWordPage(iod51[0]))
        engine.feedPage(svn, sf4.addSeconds(23), buildWordPage(iod51[2]))
        engine.feedPage(svn, sf4.addSeconds(25), buildWordPage(wt5Sf4))

        val mackSf5 = ByteArray(SubframeLayout.MACK_BYTES)
        Bits.copy(
            computeTagMac(k6, sf5, null, svn, 1, NmaStatus.OPERATIONAL, ced51),
            0, mackSf5, 0, chain.tagSizeBits
        )
        Bits.write(mackSf5, chain.tagSizeBits + 12, 4, 1L)
        writeMacseq(mackSf5, k6, svn, sf5, chain.tagSizeBits)
        feedFullMackSubframe(engine, svn, sf5, mackSf5)
        feedKeySubframe(engine, svn, k6)
        engine.flushSubframe()

        val authed51 = engine.status().satellites.first { it.svn == svn }
        assertTrue(authed51.cedCurrent)
        assertTrue(authed51.cedAuthenticated)
        assertEquals(0, engine.statistics.tagsFailed)
    }

    // ------------------------------------------------------------------------------------------
    // 4b. Regressions for review findings 1, 2, 3, 5, 6 and nits 2 & 4
    // ------------------------------------------------------------------------------------------

    @Test
    fun finding1_delayedPreForkWordAndOutOfOrderWt5ForkPreserveOrderingAndBlockSelection() {
        val svn = 14
        val sf0 = Gst(1400, 30)
        val sf1 = Gst(1400, 60)
        val sf2 = Gst(1400, 90)
        val sf3 = Gst(1400, 120)

        val words50 = (1..4).map { buildCedWord(it, 50) }
        val wt5V1 = buildWt5Word(payloadTag = 1, wn = 1400, tow = sf1.tow + 25)
        val wt5V2 = buildWt5Word(payloadTag = 2, wn = 1400, tow = sf2.tow + 25)
        val cedV1 = assembleCedBits(words50[0], words50[1], words50[2], words50[3], wt5V1)
        val cedV2 = assembleCedBits(words50[0], words50[1], words50[2], words50[3], wt5V2)

        // Part A: delayed sf0 WT 2 (IOD 50) arrives AFTER a WT 5 fork [B1(sf1, V1), B2(sf2, V2)]
        val storeA = NavDataStore(iodGrouping = true)
        for (wt in 1..4) storeA.feed(svn, sf1.addSeconds(1 + 2 * wt), words50[wt - 1])
        storeA.feed(svn, sf1.addSeconds(25), wt5V1)
        for (wt in 1..4) storeA.feed(svn, sf2.addSeconds(1 + 2 * wt), words50[wt - 1])
        storeA.feed(svn, sf2.addSeconds(25), wt5V2)
        // Delayed pre-fork sf0 WT 2 must match B1, never pull forked B2 backward to sf0
        assertTrue(storeA.feed(svn, sf0.addSeconds(1), words50[1]))

        val sf1Nav = storeA.cedAndStatus(svn, sf1, cop = 2, forwardDeadline = sf2.addSeconds(21))
        assertNotNull(sf1Nav)
        assertArrayEquals(cedV1, sf1Nav!!.bits)
        assertNull(storeA.cedAndStatus(svn, sf0))
        val sf0Forward = storeA.cedAndStatus(svn, sf0, cop = 1, forwardDeadline = sf1.addSeconds(27))
        assertNotNull(sf0Forward)
        assertArrayEquals(cedV1, sf0Forward!!.bits)
        val sf2Nav = storeA.cedAndStatus(svn, sf2)
        assertNotNull(sf2Nav)
        assertArrayEquals(cedV2, sf2Nav!!.bits)

        // Part B: out-of-order WT 5 fork when blocks already contain a later IOD [B50(sf0), B51(sf2)]
        // must insert B50_fork(sf1) in sorted order so B51(sf2) stays at the tail
        val storeB = NavDataStore(iodGrouping = true)
        val words51 = (1..4).map { buildCedWord(it, 51) }
        val wt5_50V1 = buildWt5Word(payloadTag = 1, wn = 1400, tow = sf0.tow + 25)
        val wt5_50V2 = buildWt5Word(payloadTag = 2, wn = 1400, tow = sf1.tow + 25)
        val wt5_51 = buildWt5Word(payloadTag = 3, wn = 1400, tow = sf2.tow + 25)
        val ced50V1 = assembleCedBits(words50[0], words50[1], words50[2], words50[3], wt5_50V1)
        val ced50V2 = assembleCedBits(words50[0], words50[1], words50[2], words50[3], wt5_50V2)
        val ced51 = assembleCedBits(words51[0], words51[1], words51[2], words51[3], wt5_51)

        for (wt in 1..4) storeB.feed(svn, sf0.addSeconds(1 + 2 * wt), words50[wt - 1])
        storeB.feed(svn, sf0.addSeconds(25), wt5_50V1)
        for (wt in 1..4) storeB.feed(svn, sf2.addSeconds(1 + 2 * wt), words51[wt - 1])
        storeB.feed(svn, sf2.addSeconds(25), wt5_51)

        // Out-of-order sf1 IOD 50 + WT 5 fork arrives between B50(sf0) and B51(sf2)
        assertTrue(storeB.feed(svn, sf1.addSeconds(1), words50[1]))
        assertTrue(storeB.feed(svn, sf1.addSeconds(25), wt5_50V2))

        assertArrayEquals(ced50V1, storeB.cedAndStatus(svn, sf0)!!.bits)
        assertArrayEquals(ced50V2, storeB.cedAndStatus(svn, sf1)!!.bits)
        assertArrayEquals(ced51, storeB.cedAndStatus(svn, sf2)!!.bits)

        // Continuing IOD 51 in sf3 with only WT 2 + WT 5 verifies B51 stayed at the tail of blocks
        assertTrue(storeB.feed(svn, sf3.addSeconds(1), words51[1]))
        assertTrue(storeB.feed(svn, sf3.addSeconds(25), buildWt5Word(3, 1400, sf3.tow + 25)))
        val sf3Nav = storeB.cedAndStatus(svn, sf3, cop = 1, forwardDeadline = null)
        assertNotNull(sf3Nav)
        assertEquals(0, sf3Nav!!.maxAge)
        assertArrayEquals(ced51, sf3Nav.bits)
    }

    @Test
    fun finding2_outOfOrderWt5ForkAfterNextSubframeWordPreservesNextSubframeData() {
        val svn = 16
        val sf0 = Gst(1400, 30)
        val sf1 = Gst(1400, 60)
        val sf2 = Gst(1400, 90)

        val words50 = (1..4).map { buildCedWord(it, 50) }
        val wt5V1 = buildWt5Word(payloadTag = 1, wn = 1400, tow = sf0.tow + 25)
        val wt5V2Sf1 = buildWt5Word(payloadTag = 2, wn = 1400, tow = sf1.tow + 25)
        val wt5V2Sf2 = buildWt5Word(payloadTag = 2, wn = 1400, tow = sf2.tow + 25)
        val cedV1 = assembleCedBits(words50[0], words50[1], words50[2], words50[3], wt5V1)
        val cedV2 = assembleCedBits(words50[0], words50[1], words50[2], words50[3], wt5V2Sf1)

        // Part A: sf2 + 1 WT 2 arrives BEFORE slightly out-of-order sf1 + 25 WT 5 fork (V2)
        val storeA = NavDataStore(iodGrouping = true)
        for (wt in 1..4) storeA.feed(svn, sf0.addSeconds(1 + 2 * wt), words50[wt - 1])
        storeA.feed(svn, sf0.addSeconds(25), wt5V1)
        for (wt in 1..4) storeA.feed(svn, sf1.addSeconds(1 + 2 * wt), words50[wt - 1])
        // sf2 WT 2 arrives before sf1 WT 5
        storeA.feed(svn, sf2.addSeconds(1), words50[1])
        assertTrue(storeA.feed(svn, sf1.addSeconds(25), wt5V2Sf1))
        // Later sf2 WT 5 (same V2 slice) arrives with no other WT 1..4 in sf2
        assertTrue(storeA.feed(svn, sf2.addSeconds(25), wt5V2Sf2))

        val sf2NavA = storeA.cedAndStatus(svn, sf2, cop = 1, forwardDeadline = null)
        assertNotNull(sf2NavA)
        assertEquals(0, sf2NavA!!.maxAge)
        assertFalse(sf2NavA.forwardLinked)
        assertArrayEquals(cedV2, sf2NavA.bits)
        assertArrayEquals(cedV1, storeA.cedAndStatus(svn, sf0)!!.bits)
        assertArrayEquals(cedV2, storeA.cedAndStatus(svn, sf1)!!.bits)

        // Part B: WT 2 was missing in sf0/sf1 and first arrived at sf2 + 1 before sf1 + 25 WT 5 fork
        val storeB = NavDataStore(iodGrouping = true)
        for (wt in listOf(1, 3, 4)) storeB.feed(svn, sf0.addSeconds(1 + 2 * wt), words50[wt - 1])
        storeB.feed(svn, sf0.addSeconds(25), wt5V1)
        for (wt in listOf(1, 3, 4)) storeB.feed(svn, sf1.addSeconds(1 + 2 * wt), words50[wt - 1])
        storeB.feed(svn, sf2.addSeconds(1), words50[1])
        assertTrue(storeB.feed(svn, sf1.addSeconds(25), wt5V2Sf1))

        val sf2NavB = storeB.cedAndStatus(svn, sf2)
        assertNotNull(sf2NavB)
        assertArrayEquals(cedV2, sf2NavB!!.bits)
        val sf1ForwardB = storeB.cedAndStatus(svn, sf1, cop = 1, forwardDeadline = sf2.addSeconds(21))
        assertNotNull(sf1ForwardB)
        assertTrue(sf1ForwardB!!.forwardLinked)
        assertArrayEquals(cedV2, sf1ForwardB.bits)
        assertNull(storeB.cedAndStatus(svn, sf1))
        assertNull(storeB.cedAndStatus(svn, sf0))
    }

    @Test
    fun finding3_sameIodSliceChangeInLaterSubframeForksWithoutLeakingFutureSlices() {
        val svn = 19
        val sf0 = Gst(1400, 30)
        val sf1 = Gst(1400, 60)
        val sf5 = sf0.addSubframes(5)

        val wt1 = buildCedWord(1, 88, salt = 1)
        val wt2SliceA = buildCedWord(2, 88, salt = 1)
        val wt2SliceB = buildCedWord(2, 88, salt = 2)
        val wt2SliceC = buildCedWord(2, 88, salt = 3)
        val wt3 = buildCedWord(3, 88, salt = 1)
        val wt4 = buildCedWord(4, 88, salt = 1)
        val wt5 = buildWt5Word(1, 1400, sf0.tow + 25)

        val cedA = assembleCedBits(wt1, wt2SliceA, wt3, wt4, wt5)
        val cedB = assembleCedBits(wt1, wt2SliceB, wt3, wt4, wt5)
        val cedC = assembleCedBits(wt1, wt2SliceC, wt3, wt4, wt5)

        // Part A: sf0 complete block (both direct = false and direct = true slice A) followed by
        // sf1 + 1 (slice B) and sf5 + 1 (slice C) must fork without leaking future slices to sf0
        for (initialDirect in listOf(false, true)) {
            val store = NavDataStore(iodGrouping = true)
            assertTrue(store.feed(svn, sf0.addSeconds(21), wt1, direct = true))
            assertTrue(store.feed(svn, sf0.addSeconds(1), wt2SliceA, direct = initialDirect))
            assertTrue(store.feed(svn, sf0.addSeconds(23), wt3, direct = true))
            assertTrue(store.feed(svn, sf0.addSeconds(3), wt4, direct = true))
            assertTrue(store.feed(svn, sf0.addSeconds(25), wt5, direct = true))

            assertTrue(store.feed(svn, sf1.addSeconds(1), wt2SliceB, direct = true))
            assertTrue(store.feed(svn, sf5.addSeconds(1), wt2SliceC, direct = true))

            val navSf0 = store.cedAndStatus(svn, sf0)
            assertNotNull(navSf0)
            assertArrayEquals(cedA, navSf0!!.bits)

            val navSf1 = store.cedAndStatus(svn, sf1)
            assertNotNull(navSf1)
            assertArrayEquals(cedB, navSf1!!.bits)

            val navSf5 = store.cedAndStatus(svn, sf5)
            assertNotNull(navSf5)
            assertArrayEquals(cedC, navSf5!!.bits)
        }

        // Part B: same-subframe direct = false -> direct = true upgrade still updates in place
        val storeUpgrade = NavDataStore(iodGrouping = true)
        storeUpgrade.feed(svn, sf0.addSeconds(21), wt1, direct = true)
        storeUpgrade.feed(svn, sf0.addSeconds(1), wt2SliceA, direct = false)
        storeUpgrade.feed(svn, sf0.addSeconds(23), wt3, direct = true)
        storeUpgrade.feed(svn, sf0.addSeconds(3), wt4, direct = true)
        storeUpgrade.feed(svn, sf0.addSeconds(25), wt5, direct = true)
        assertTrue(storeUpgrade.feed(svn, sf0.addSeconds(1), wt2SliceB, direct = true))
        val upgraded = storeUpgrade.cedAndStatus(svn, sf0)
        assertNotNull(upgraded)
        assertArrayEquals(cedB, upgraded!!.bits)

        // Part C: sf0 missing WT 2 and completed at sf1 + 1 requires forwardDeadline
        val storeMissing = NavDataStore(iodGrouping = true)
        storeMissing.feed(svn, sf0.addSeconds(21), wt1, direct = true)
        storeMissing.feed(svn, sf0.addSeconds(23), wt3, direct = true)
        storeMissing.feed(svn, sf0.addSeconds(3), wt4, direct = true)
        storeMissing.feed(svn, sf0.addSeconds(25), wt5, direct = true)
        storeMissing.feed(svn, sf1.addSeconds(1), wt2SliceB, direct = true)

        assertNull(storeMissing.cedAndStatus(svn, sf0))
        val linked = storeMissing.cedAndStatus(
            svn, sf0, cop = 1, forwardDeadline = sf1.addSeconds(21)
        )
        assertNotNull(linked)
        assertTrue(linked!!.forwardLinked)
        assertArrayEquals(cedB, linked.bits)
        val navAtSf1 = storeMissing.cedAndStatus(svn, sf1)
        assertNotNull(navAtSf1)
        assertFalse(navAtSf1!!.forwardLinked)
        assertArrayEquals(cedB, navAtSf1.bits)
    }

    @Test
    fun finding5_ambiguousSubframeUndoesPrematureWt5AndKeptWt5PreservesEarliestGst() {
        val svn = 21
        val sf0 = Gst(1400, 30)
        val sf1 = Gst(1400, 60)

        val iod76 = (1..4).map { buildCedWord(it, 76) }
        val iod77 = (1..4).map { buildCedWord(it, 77) }
        val wt5V1 = buildWt5Word(payloadTag = 1, wn = 1400, tow = sf0.tow + 25)
        val wt5V2 = buildWt5Word(payloadTag = 2, wn = 1400, tow = sf1.tow + 15)
        val ced76V1 = assembleCedBits(iod76[0], iod76[1], iod76[2], iod76[3], wt5V1)

        // Case 1: direct WT 5 fork at slot 7 (+15) after WT 2 IOD 76 and BEFORE WT 1 IOD 77
        val storeDirectFork = NavDataStore(iodGrouping = true)
        for (wt in 1..4) storeDirectFork.feed(svn, sf0.addSeconds(1 + 2 * wt), iod76[wt - 1])
        storeDirectFork.feed(svn, sf0.addSeconds(25), wt5V1)
        assertTrue(storeDirectFork.feed(svn, sf1.addSeconds(1), iod76[1]))
        assertTrue(storeDirectFork.feed(svn, sf1.addSeconds(15), wt5V2))
        // Second IOD in sf1 marks sf1 ambiguous and rolls back the premature WT 5 fork
        assertTrue(storeDirectFork.feed(svn, sf1.addSeconds(21), iod77[0]))

        val recoveredDirect = storeDirectFork.cedAndStatus(
            svn, sf1, cop = 2, forwardDeadline = null
        )
        assertNotNull(recoveredDirect)
        assertEquals(1, recoveredDirect!!.maxAge)
        assertArrayEquals(ced76V1, recoveredDirect.bits)
        assertNull(storeDirectFork.cedAndStatus(svn, sf1, cop = 1, forwardDeadline = null))
        assertArrayEquals(ced76V1, storeDirectFork.cedAndStatus(svn, sf0)!!.bits)

        // Case 2: direct WT 5 initial attachment rolled back when second IOD arrives in sf1
        val storeDirectInit = NavDataStore(iodGrouping = true)
        for (wt in 1..4) storeDirectInit.feed(svn, sf0.addSeconds(1 + 2 * wt), iod76[wt - 1])
        assertTrue(storeDirectInit.feed(svn, sf1.addSeconds(1), iod76[1]))
        assertTrue(storeDirectInit.feed(svn, sf1.addSeconds(15), wt5V1))
        assertTrue(storeDirectInit.feed(svn, sf1.addSeconds(21), iod77[0]))
        assertNull(storeDirectInit.cedAndStatus(svn, sf1, cop = 2, forwardDeadline = null))

        // Case 3: deferred keptWt5 popped by WT 2 IOD 76 before WT 1 IOD 77 is undone and
        // decrements wt5DeferredLinks back to 0
        val storeDeferred = NavDataStore(iodGrouping = true)
        for (wt in 1..4) storeDeferred.feed(svn, sf0.addSeconds(1 + 2 * wt), iod76[wt - 1])
        storeDeferred.feed(svn, sf0.addSeconds(25), wt5V1)
        assertTrue(storeDeferred.feed(svn, sf1.addSeconds(1), wt5V2))
        assertEquals(0, storeDeferred.wt5DeferredLinks)
        assertTrue(storeDeferred.feed(svn, sf1.addSeconds(3), iod76[1]))
        assertEquals(1, storeDeferred.wt5DeferredLinks)
        assertTrue(storeDeferred.feed(svn, sf1.addSeconds(21), iod77[0]))
        assertEquals(0, storeDeferred.wt5DeferredLinks)

        val recoveredDeferred = storeDeferred.cedAndStatus(
            svn, sf1, cop = 2, forwardDeadline = null
        )
        assertNotNull(recoveredDeferred)
        assertEquals(1, recoveredDeferred!!.maxAge)
        assertArrayEquals(ced76V1, recoveredDeferred.bits)

        // Case 4: keptWt5 repeated identical 67-bit slice at sf1 + 15 then sf1 + 25 (only TOW
        // changed) followed by WT 4 at sf1 + 3 keeps linkGst anchored at sf1 + 15 (pageEnd +17)
        val storeRepeated = NavDataStore(iodGrouping = true)
        val iod10 = (1..4).map { buildCedWord(it, 10) }
        for (wt in 1..3) storeRepeated.feed(svn, sf0.addSeconds(1 + 2 * wt), iod10[wt - 1])
        assertTrue(
            storeRepeated.feed(svn, sf1.addSeconds(15), buildWt5Word(1, 1400, sf1.tow + 15))
        )
        assertTrue(
            storeRepeated.feed(svn, sf1.addSeconds(25), buildWt5Word(1, 1400, sf1.tow + 25))
        )
        assertTrue(storeRepeated.feed(svn, sf1.addSeconds(3), iod10[3]))
        assertEquals(1, storeRepeated.wt5DeferredLinks)

        val acceptedAt17 = storeRepeated.cedAndStatus(
            svn, sf0, cop = 1, forwardDeadline = sf1.addSeconds(17)
        )
        assertNotNull(acceptedAt17)
        assertTrue(acceptedAt17!!.forwardLinked)
        assertNull(
            storeRepeated.cedAndStatus(svn, sf0, cop = 1, forwardDeadline = sf1.addSeconds(15))
        )
    }

    @Test
    fun timeUncertainInGstNav_succeedsNonForwardLinkedAtEngineLevel() {
        val chain = standardChain()
        val sf0 = Gst(1400, 30)
        val sf1 = Gst(1400, 60)
        val sf2 = Gst(1400, 90)
        val k2 = TeslaKey(Bits.fromHex("2233445566778899AABBCCDDEEFF0011"), chain, sf2)
        val k1 = k2.previous()
        val k0 = k1.previous()

        val svn = 6
        val words = (1..4).map { buildCedWord(it, 81) }
        val wt5 = buildWt5Word(2, 1400, sf0.tow + 25)
        val cedBits = assembleCedBits(words[0], words[1], words[2], words[3], wt5)

        val mackSf1 = ByteArray(SubframeLayout.MACK_BYTES)
        val tag0 = computeTagMac(k2, sf1, null, svn, 1, NmaStatus.OPERATIONAL, cedBits)
        Bits.copy(tag0, 0, mackSf1, 0, chain.tagSizeBits)
        Bits.write(mackSf1, chain.tagSizeBits + 12, 4, 1L)
        writeMacseq(mackSf1, k2, svn, sf1, chain.tagSizeBits)

        val engine = OsnmaEngine(
            merkleRoot = null,
            storedKey = k0.toStored(),
            config = OsnmaConfig.BASELINE.copy(iodNavDataLink = true)
        )
        // sf0: WT 2 and WT 4 arrive with timeCertain = false (stored at subframe start sf0 ->
        // effectivePageEnd = sf0 + 31 = sf1 + 1 <= forwardDeadline)
        engine.feedPage(svn, sf0.addSeconds(1), buildWordPage(words[1]), timeCertain = false)
        engine.feedPage(svn, sf0.addSeconds(3), buildWordPage(words[3]), timeCertain = false)
        engine.feedPage(svn, sf0.addSeconds(21), buildWordPage(words[0]), timeCertain = true)
        engine.feedPage(svn, sf0.addSeconds(23), buildWordPage(words[2]), timeCertain = true)
        engine.feedPage(svn, sf0.addSeconds(25), buildWordPage(wt5), timeCertain = true)

        feedFullMackSubframe(engine, svn, sf1, mackSf1)
        feedKeySubframe(engine, svn, k2)
        engine.flushSubframe()

        assertEquals(0, engine.statistics.tagsFailed)
        assertEquals(1, engine.statistics.tagsOkAdkd0)
        assertEquals(0, engine.optimizationStatistics.iodForwardLinkedTags)
        val sat = engine.status().satellites.first { it.svn == svn }
        assertTrue(sat.cedAuthenticated)
        assertTrue(sat.cedCurrent)
    }

    @Test
    fun computeForwardDeadline_ignoresTagInfoSlotsOutsideMacLookupTable() {
        // KS = 128, TS = 40 -> mack.numTags = 6, while MACLT 40 has nt = 4 (slots 0..3).
        // Slot 4's Tag-Info sits at bits 264..279 (page 8), outside MACLT 40.
        val chain = standardChain(keySizeBytes = 16, tagSizeBits = 40, macLookupTable = 40)
        val sf0 = Gst(1400, 30)
        val sf1 = Gst(1400, 60)
        val sf2 = Gst(1400, 90)
        val k2 = TeslaKey(Bits.fromHex("33445566778899AABBCCDDEEFF001122"), chain, sf2)
        val k1 = k2.previous()
        val k0 = k1.previous()

        val svn = 6
        val words = (1..4).map { buildCedWord(it, 72) }
        val wt5 = buildWt5Word(5, 1400, sf0.tow + 25)
        val cedBits = assembleCedBits(words[0], words[1], words[2], words[3], wt5)

        val mackSf1 = ByteArray(SubframeLayout.MACK_BYTES)
        val tag0 = computeTagMac(k2, sf1, null, svn, 1, NmaStatus.OPERATIONAL, cedBits)
        Bits.copy(tag0, 0, mackSf1, 0, chain.tagSizeBits)
        Bits.write(mackSf1, chain.tagSizeBits + 12, 4, 1L)
        writeMacseq(mackSf1, k2, svn, sf1, chain.tagSizeBits)

        fun runWithTrailingPage8(wt4Slot: Int): OsnmaEngine {
            val engine = OsnmaEngine(
                merkleRoot = null,
                storedKey = k0.toStored(),
                config = OsnmaConfig.BASELINE.copy(iodNavDataLink = true)
            )
            engine.feedPage(svn, sf0.addSeconds(21), buildWordPage(words[0]))
            engine.feedPage(svn, sf0.addSeconds(23), buildWordPage(words[2]))
            engine.feedPage(svn, sf0.addSeconds(25), buildWordPage(wt5))

            val hdr = operationalHeaderByte()
            val filler = ByteArray(16).also { Bits.write(it, 0, 6, 0L) }
            // Deliver Tag 0 (pages 0..1 -> tagInfoCutoff = +5) plus non-MACLT page 8
            val mackPages = setOf(0, 1, 8)
            val navWords = mapOf(0 to words[1], wt4Slot to words[3])
            for (p in 0 until SubframeLayout.PAGES) {
                val word = navWords[p]
                val hasMack = p in mackPages
                if (word == null && !hasMack) continue
                val h = if (hasMack && p == 0) hdr else if (hasMack) 0x01 else 0
                val slice = if (hasMack) mackSf1.copyOfRange(p * 4, p * 4 + 4) else ByteArray(4)
                engine.feedPage(
                    svn,
                    sf1.addSeconds(1 + 2 * p),
                    buildWordPage(word ?: filler, h, slice)
                )
            }
            feedKeySubframe(engine, svn, k2)
            engine.flushSubframe()
            return engine
        }

        // WT 4 at slot 2 (+5..+7 > +5): non-MACLT slot 4 on page 8 must NOT extend lastTagInfoPage
        val slot2Rejected = runWithTrailingPage8(wt4Slot = 2)
        assertEquals(0, slot2Rejected.statistics.tagsFailed)
        assertEquals(0, slot2Rejected.statistics.tagsOkAdkd0)
        assertEquals(0, slot2Rejected.optimizationStatistics.iodForwardLinkedTags)

        // Control: WT 4 at slot 1 (+3..+5 <= +5) still authenticates via Tag 0
        val slot1Accepted = runWithTrailingPage8(wt4Slot = 1)
        assertEquals(0, slot1Accepted.statistics.tagsFailed)
        assertEquals(1, slot1Accepted.statistics.tagsOkAdkd0)
        assertEquals(1, slot1Accepted.optimizationStatistics.iodForwardLinkedTags)
    }

    @Test
    fun undoSubframeWt5_laterConfirmationPreservesInitialAttachAndFork() {
        val svn = 22
        val sf0 = Gst(1400, 30)
        val sf1 = Gst(1400, 60)
        val sf2 = Gst(1400, 90)
        val sf3 = Gst(1400, 120)

        val iod76 = (1..4).map { buildCedWord(it, 76) }
        val iod77 = (1..4).map { buildCedWord(it, 77) }
        val wt5V1Sf0 = buildWt5Word(payloadTag = 1, wn = 1400, tow = sf0.tow + 25)
        val wt5V1Sf1 = buildWt5Word(payloadTag = 1, wn = 1400, tow = sf1.tow + 25)
        val wt5V1Sf2 = buildWt5Word(payloadTag = 1, wn = 1400, tow = sf2.tow + 25)
        val wt5V2Sf1 = buildWt5Word(payloadTag = 2, wn = 1400, tow = sf1.tow + 25)
        val wt5V2Sf2 = buildWt5Word(payloadTag = 2, wn = 1400, tow = sf2.tow + 25)
        val wt5V2Sf3 = buildWt5Word(payloadTag = 2, wn = 1400, tow = sf3.tow + 25)
        val ced76V1 = assembleCedBits(iod76[0], iod76[1], iod76[2], iod76[3], wt5V1Sf1)
        val ced76V2 = assembleCedBits(iod76[0], iod76[1], iod76[2], iod76[3], wt5V2Sf1)

        // Part A: InitialAttach at sf1 later confirmed by sf2 WT 5; delayed sf1 IOD 77 marks sf1
        // ambiguous without wiping V1 from sf2, and sf3 WT 5 (V2) forks cleanly instead of
        // overwriting sf2 in place
        val storeInit = NavDataStore(iodGrouping = true)
        for (wt in 1..4) storeInit.feed(svn, sf0.addSeconds(1 + 2 * wt), iod76[wt - 1])
        assertTrue(storeInit.feed(svn, sf1.addSeconds(1), iod76[1]))
        assertTrue(storeInit.feed(svn, sf1.addSeconds(25), wt5V1Sf1))
        assertTrue(storeInit.feed(svn, sf2.addSeconds(1), iod76[1]))
        assertTrue(storeInit.feed(svn, sf2.addSeconds(25), wt5V1Sf2))
        // Delayed conflicting IOD in sf1 marks sf1 AMBIGUOUS_IOD
        assertTrue(storeInit.feed(svn, sf1.addSeconds(21), iod77[0]))

        val sf2AfterUndo = storeInit.cedAndStatus(svn, sf2)
        assertNotNull(sf2AfterUndo)
        assertEquals(0, sf2AfterUndo!!.maxAge)
        assertArrayEquals(ced76V1, sf2AfterUndo.bits)
        assertNull(storeInit.cedAndStatus(svn, sf1))

        // sf3 WT 5 (V2 != V1) must fork a new block rather than overwriting sf2's V1 in place
        assertTrue(storeInit.feed(svn, sf3.addSeconds(1), iod76[1]))
        assertTrue(storeInit.feed(svn, sf3.addSeconds(25), wt5V2Sf3))
        assertArrayEquals(ced76V1, storeInit.cedAndStatus(svn, sf2)!!.bits)
        val sf3AfterFork = storeInit.cedAndStatus(svn, sf3)
        assertNotNull(sf3AfterFork)
        assertEquals(0, sf3AfterFork!!.maxAge)
        assertArrayEquals(ced76V2, sf3AfterFork.bits)

        // Part B: Fork at sf1 (V2) later confirmed by sf2 WT 5 (V2); delayed sf1 IOD 77 marks sf1
        // ambiguous -> sf1 recovers pre-fork V1 while sf2 retains confirmed V2
        val storeFork = NavDataStore(iodGrouping = true)
        for (wt in 1..4) storeFork.feed(svn, sf0.addSeconds(1 + 2 * wt), iod76[wt - 1])
        assertTrue(storeFork.feed(svn, sf0.addSeconds(25), wt5V1Sf0))
        assertTrue(storeFork.feed(svn, sf1.addSeconds(1), iod76[1]))
        assertTrue(storeFork.feed(svn, sf1.addSeconds(25), wt5V2Sf1))
        assertTrue(storeFork.feed(svn, sf2.addSeconds(1), iod76[1]))
        assertTrue(storeFork.feed(svn, sf2.addSeconds(25), wt5V2Sf2))
        // Delayed conflicting IOD in sf1 marks sf1 AMBIGUOUS_IOD
        assertTrue(storeFork.feed(svn, sf1.addSeconds(21), iod77[0]))

        val sf1Recovered = storeFork.cedAndStatus(
            svn, sf1, cop = 2, forwardDeadline = sf2.addSeconds(21)
        )
        assertNotNull(sf1Recovered)
        assertArrayEquals(ced76V1, sf1Recovered!!.bits)
        val sf2Retained = storeFork.cedAndStatus(svn, sf2)
        assertNotNull(sf2Retained)
        assertEquals(0, sf2Retained!!.maxAge)
        assertArrayEquals(ced76V2, sf2Retained.bits)
    }

    @Test
    fun findMatchingBlock_backwardPullAndLatestSubframeFallback() {
        val svn = 23
        val sf0 = Gst(1400, 30)
        val sf1 = Gst(1400, 60)
        val sf2 = Gst(1400, 90)

        val iod10 = (1..4).map { buildCedWord(it, 10) }
        val iod11 = (1..4).map { buildCedWord(it, 11) }
        val wt5Sf0 = buildWt5Word(payloadTag = 1, wn = 1400, tow = sf0.tow + 25)
        val wt5Sf1 = buildWt5Word(payloadTag = 2, wn = 1400, tow = sf1.tow + 25)
        val ced10 = assembleCedBits(iod10[0], iod10[1], iod10[2], iod10[3], wt5Sf0)
        val ced11 = assembleCedBits(iod11[0], iod11[1], iod11[2], iod11[3], wt5Sf1)

        // Part A1: [B0(10, sf0), B1(11, sf2)] + delayed sf1 (WT 1, 3, 5 of IOD 11) merges into B1
        val storePull = NavDataStore(iodGrouping = true)
        for (wt in 1..4) storePull.feed(svn, sf0.addSeconds(1 + 2 * wt), iod10[wt - 1])
        storePull.feed(svn, sf0.addSeconds(25), wt5Sf0)
        storePull.feed(svn, sf2.addSeconds(1), iod11[1])
        storePull.feed(svn, sf2.addSeconds(3), iod11[3])
        // Delayed sf1 words of IOD 11 must merge backward into B1 rather than splitting
        assertTrue(storePull.feed(svn, sf1.addSeconds(21), iod11[0]))
        assertTrue(storePull.feed(svn, sf1.addSeconds(23), iod11[2]))
        assertTrue(storePull.feed(svn, sf1.addSeconds(25), wt5Sf1))

        val sf1Forward = storePull.cedAndStatus(
            svn, sf1, cop = 1, forwardDeadline = sf2.addSeconds(21)
        )
        assertNotNull(sf1Forward)
        assertTrue(sf1Forward!!.forwardLinked)
        assertEquals(0, sf1Forward.maxAge)
        assertArrayEquals(ced11, sf1Forward.bits)
        assertNull(storePull.cedAndStatus(svn, sf1))
        assertArrayEquals(ced11, storePull.cedAndStatus(svn, sf2)!!.bits)

        // Part A2: [B0(10, sf1), B1(11, sf2)] + delayed sf0 IOD 11 must NOT merge across B0
        val storeBlocked = NavDataStore(iodGrouping = true)
        for (wt in 1..4) storeBlocked.feed(svn, sf1.addSeconds(1 + 2 * wt), iod10[wt - 1])
        storeBlocked.feed(svn, sf1.addSeconds(25), buildWt5Word(1, 1400, sf1.tow + 25))
        storeBlocked.feed(svn, sf2.addSeconds(1), iod11[1])
        storeBlocked.feed(svn, sf2.addSeconds(3), iod11[3])
        assertTrue(storeBlocked.feed(svn, sf0.addSeconds(21), iod11[0]))
        assertTrue(storeBlocked.feed(svn, sf0.addSeconds(23), iod11[2]))
        assertTrue(storeBlocked.feed(svn, sf0.addSeconds(25), buildWt5Word(2, 1400, sf0.tow + 25)))

        assertNull(storeBlocked.cedAndStatus(svn, sf0, cop = 1, forwardDeadline = sf2.addSeconds(21)))
        assertNull(storeBlocked.cedAndStatus(svn, sf2))
        assertArrayEquals(ced10, storeBlocked.cedAndStatus(svn, sf1)!!.bits)

        // Part B: fallback gate uses latestSubframeBySvn rather than blocks.last().lastUpdatedSubframe
        val storeFallback = NavDataStore(iodGrouping = true)
        for (wt in 1..4) storeFallback.feed(svn, sf0.addSeconds(1 + 2 * wt), iod10[wt - 1])
        storeFallback.feed(svn, sf0.addSeconds(25), wt5Sf0)
        // sf2 + 1 WT 1 (IOD 10) advances B0 and latestSubframeBySvn to sf2
        assertTrue(storeFallback.feed(svn, sf2.addSeconds(1), iod10[0]))
        // Out-of-order sf1 + 1 WT 2 (IOD 11) creates B1(first=sf1, lastUpdated=sf1) at tail
        assertTrue(storeFallback.feed(svn, sf1.addSeconds(1), iod11[1]))
        // sf2 + 3 WT 4 (IOD 10) must match B0 rather than shadowing B0 with an incomplete B2
        assertTrue(storeFallback.feed(svn, sf2.addSeconds(3), iod10[3]))

        val sf2Nav = storeFallback.cedAndStatus(svn, sf2)
        assertNotNull(sf2Nav)
        assertArrayEquals(ced10, sf2Nav!!.bits)
    }

    @Test
    fun staleConflictingCedSlice_rejectedPastPruningHorizonAndWithinWindow() {
        val svn = 25
        val sf0 = Gst(1400, 30)
        val sf1 = Gst(1400, 60)

        val wt1 = buildCedWord(1, 88, salt = 1)
        val wt2SliceA = buildCedWord(2, 88, salt = 1)
        val wt2SliceB = buildCedWord(2, 88, salt = 2)
        val wt3 = buildCedWord(3, 88, salt = 1)
        val wt4 = buildCedWord(4, 88, salt = 1)
        val wt5 = buildWt5Word(payloadTag = 1, wn = 1400, tow = sf0.tow + 25)
        val cedA = assembleCedBits(wt1, wt2SliceA, wt3, wt4, wt5)

        // Case A: past pruning horizon (sf0..sf35 active IOD 88 slice A, delayed sf3 WT 2 slice B)
        val storePastHorizon = NavDataStore(depthSubframes = 30, iodGrouping = true)
        storePastHorizon.feed(svn, sf0.addSeconds(21), wt1)
        storePastHorizon.feed(svn, sf0.addSeconds(1), wt2SliceA)
        storePastHorizon.feed(svn, sf0.addSeconds(23), wt3)
        storePastHorizon.feed(svn, sf0.addSeconds(3), wt4)
        storePastHorizon.feed(svn, sf0.addSeconds(25), wt5)
        for (step in 1..35) {
            val sf = sf0.addSubframes(step)
            storePastHorizon.feed(svn, sf.addSeconds(21), wt1)
            storePastHorizon.feed(svn, sf.addSeconds(25), buildWt5Word(1, 1400, sf.tow + 25))
        }
        val sf3 = sf0.addSubframes(3)
        val sf35 = sf0.addSubframes(35)
        assertFalse(storePastHorizon.feed(svn, sf3.addSeconds(1), wt2SliceB))
        val navSf35 = storePastHorizon.cedAndStatus(svn, sf35)
        assertNotNull(navSf35)
        assertArrayEquals(cedA, navSf35!!.bits)

        // Case B: within window, 1-subframe out-of-order conflicting WT 2 slice never clobbers sf1
        val storeWithinWindow = NavDataStore(iodGrouping = true)
        storeWithinWindow.feed(svn, sf0.addSeconds(21), wt1)
        storeWithinWindow.feed(svn, sf0.addSeconds(23), wt3)
        storeWithinWindow.feed(svn, sf0.addSeconds(3), wt4)
        storeWithinWindow.feed(svn, sf0.addSeconds(25), wt5)
        assertTrue(storeWithinWindow.feed(svn, sf1.addSeconds(1), wt2SliceA))
        // Delayed sf0 WT 2 with conflicting slice B must be rejected
        assertFalse(storeWithinWindow.feed(svn, sf0.addSeconds(1), wt2SliceB))
        val navSf1 = storeWithinWindow.cedAndStatus(svn, sf1)
        assertNotNull(navSf1)
        assertArrayEquals(cedA, navSf1!!.bits)
        assertNull(storeWithinWindow.cedAndStatus(svn, sf0))
    }

    @Test
    fun sameGstTag_slowMacOverPriorIodDoesNotOverwriteAdkd0NewerIod() {
        val chain = standardChain(keySizeBytes = 16, tagSizeBits = 40, macLookupTable = 33)
        val svn = 6
        val sf0 = Gst(1400, 0)
        val sf1 = Gst(1400, 30) // Mid-subframe cutover: IOD 10 slots 0..1, IOD 11 slots 10..11
        val sf2 = Gst(1400, 60) // msg = 0: Tag 0 (ADKD 0, COP=1) + Tag 4 (F12S, ADKD 12, COP=2)
        val sf3 = Gst(1400, 90) // K(sf3) verifies sf2 ADKD 0
        val sfSlowKey = sf2.addSubframes(11) // +330 s: K(sf13) verifies sf2 Slow MAC (same gstTag)

        val kSlow = TeslaKey(Bits.fromHex("445566778899AABBCCDDEEFF00112233"), chain, sfSlowKey)
        val k3 = kSlow.derive(sfSlowKey.subframesSince(sf3))
        val k0 = kSlow.derive(sfSlowKey.subframesSince(sf0))

        val iod10 = (1..4).map { buildCedWord(it, 10) }
        val iod11 = (1..4).map { buildCedWord(it, 11) }
        val wt5Iod10 = buildWt5Word(payloadTag = 1, wn = 1400, tow = sf0.tow + 25)
        val wt5Iod11 = buildWt5Word(payloadTag = 2, wn = 1400, tow = sf2.tow + 5)
        val ced10 = assembleCedBits(iod10[0], iod10[1], iod10[2], iod10[3], wt5Iod10)
        val ced11 = assembleCedBits(iod11[0], iod11[1], iod11[2], iod11[3], wt5Iod11)

        val step = chain.tagSizeBits + 16
        val mackSf2 = ByteArray(SubframeLayout.MACK_BYTES)
        // Tag 0: ADKD 0, COP = 1 -> selects forward-linked newer IOD 11
        val adkd0Tag = computeTagMac(k3, sf2, null, svn, 1, NmaStatus.OPERATIONAL, ced11)
        Bits.copy(adkd0Tag, 0, mackSf2, 0, chain.tagSizeBits)
        Bits.write(mackSf2, chain.tagSizeBits + 12, 4, 1L)
        // Tag 4 (F12S): ADKD 12 (Slow MAC), COP = 2 -> selects pre-existing IOD 10
        val slowOffset = 4 * step
        val slowTag = computeTagMac(kSlow, sf2, svn, svn, 5, NmaStatus.OPERATIONAL, ced10)
        Bits.copy(slowTag, 0, mackSf2, slowOffset, chain.tagSizeBits)
        Bits.write(mackSf2, slowOffset + chain.tagSizeBits, 8, svn.toLong())
        Bits.write(mackSf2, slowOffset + chain.tagSizeBits + 8, 4, 12L)
        Bits.write(mackSf2, slowOffset + chain.tagSizeBits + 12, 4, 2L)
        writeMacseq(mackSf2, k3, svn, sf2, chain.tagSizeBits, usedSlots = setOf(4))

        val engine = OsnmaEngine(
            merkleRoot = null,
            storedKey = k0.toStored(),
            config = OsnmaConfig.BASELINE.copy(iodNavDataLink = true)
        )

        // sf0: complete IOD 10
        engine.feedPage(svn, sf0.addSeconds(1), buildWordPage(iod10[1]))
        engine.feedPage(svn, sf0.addSeconds(3), buildWordPage(iod10[3]))
        engine.feedPage(svn, sf0.addSeconds(21), buildWordPage(iod10[0]))
        engine.feedPage(svn, sf0.addSeconds(23), buildWordPage(iod10[2]))
        engine.feedPage(svn, sf0.addSeconds(25), buildWordPage(wt5Iod10))

        // sf1: mid-subframe cutover from IOD 10 (slots 0..1) to IOD 11 (slots 10..11)
        engine.feedPage(svn, sf1.addSeconds(1), buildWordPage(iod10[1]))
        engine.feedPage(svn, sf1.addSeconds(3), buildWordPage(iod10[3]))
        engine.feedPage(svn, sf1.addSeconds(21), buildWordPage(iod11[0]))
        engine.feedPage(svn, sf1.addSeconds(23), buildWordPage(iod11[2]))

        // sf2: MACK (Tag 0 over IOD 11 + Slow MAC Tag 4 over IOD 10) + completion of IOD 11
        feedFullMackSubframe(
            engine, svn, sf2, mackSf2,
            pageWords = mapOf(0 to iod11[1], 1 to iod11[3], 2 to wt5Iod11)
        )

        // sf3: k3 authenticates IOD 11 via Tag 0 (gstTag == sf2)
        feedKeySubframe(engine, svn, k3)
        val satBeforeSlow = engine.status().satellites.first { it.svn == svn }
        assertTrue(satBeforeSlow.cedCurrent)
        assertTrue(satBeforeSlow.cedAuthenticated)
        assertEquals(40, satBeforeSlow.cedAuthBits)
        assertEquals(1, engine.statistics.tagsOkAdkd0)
        assertEquals(1, engine.optimizationStatistics.iodForwardLinkedTags)

        // sf13: kSlow verifies sf2's Slow MAC over IOD 10 (same gstTag == sf2); must NOT clobber
        // the authenticated IOD 11 record
        feedKeySubframe(engine, svn, kSlow)
        engine.flushSubframe()
        assertEquals(0, engine.statistics.tagsFailed)
        assertEquals(1, engine.statistics.tagsOkAdkd0)
        assertEquals(1, engine.statistics.tagsOkAdkd12)
        val satAfterSlow = engine.status().satellites.first { it.svn == svn }
        assertTrue(satAfterSlow.cedCurrent)
        assertTrue(satAfterSlow.cedAuthenticated)
        assertEquals(40, satAfterSlow.cedAuthBits)
    }

    // ------------------------------------------------------------------------------------------
    // 5. Before/after replay benchmarks (GSC config1 rolling offsets + 4 real phone logs)
    // ------------------------------------------------------------------------------------------

    private data class ReplayMetrics(
        val ttfaf1: Long?,
        val ttfaf4: Long?,
        val tagsOk: Int,
        val tagsFailed: Int,
        val authSats: Int,
        val iodForwardLinkedTags: Int,
        val wt5DeferredLinks: Int
    )

    private fun replayConfig1FromOffset(
        offsetSeconds: Int,
        config: OsnmaConfig
    ): ReplayMetrics {
        val startGst = config1Pages.first().gst.addSeconds(offsetSeconds)
        val engine = OsnmaEngine(
            merkleRoot = null,
            initialKeys = emptyList(),
            storedKey = config1StoredKey,
            config = config
        )
        var ttfaf1: Long? = null
        var ttfaf4: Long? = null
        var lastTagsOk = 0
        for (p in config1Pages) {
            if (p.gst < startGst) continue
            engine.feedPage(p.svn, p.gst, p.page)
            val nowTagsOk = engine.statistics.tagsOk
            if (nowTagsOk > lastTagsOk && (ttfaf1 == null || ttfaf4 == null)) {
                lastTagsOk = nowTagsOk
                val count = engine.status().authenticatedSatellites.size
                val elapsed = p.gst.totalSeconds - startGst.totalSeconds
                if (ttfaf1 == null && count >= 1) ttfaf1 = elapsed
                if (ttfaf4 == null && count >= 4) ttfaf4 = elapsed
            }
        }
        engine.flushSubframe()
        val stats = engine.statistics
        val opt = engine.optimizationStatistics
        val finalCount = engine.status().authenticatedSatellites.size
        return ReplayMetrics(
            ttfaf1 = ttfaf1,
            ttfaf4 = ttfaf4,
            tagsOk = stats.tagsOk,
            tagsFailed = stats.tagsFailed,
            authSats = finalCount,
            iodForwardLinkedTags = opt.iodForwardLinkedTags,
            wt5DeferredLinks = opt.wt5DeferredLinks
        )
    }

    @Test
    fun benchmark_rollingStartOffsets_config1_baselineVsIodLink() {
        val sb = StringBuilder()
        sb.appendLine("=== GSC Config1 Rolling Start Offset Benchmark (warm start) ===")
        sb.appendLine(
            String.format(
                "%-6s | %-8s %-8s %-6s | %-8s %-8s %-6s | %-7s %-7s %-7s | %-6s",
                "Offset", "Base1st", "Iod1st", "Delta1", "Base4SV", "Iod4SV", "Delta4",
                "BaseOk", "IodOk", "DefOk", "FwdTag"
            )
        )

        var fasterOffsets = 0
        for (offset in 0..28 step 2) {
            val base = replayConfig1FromOffset(offset, OsnmaConfig.BASELINE)
            val iod = replayConfig1FromOffset(
                offset,
                OsnmaConfig.BASELINE.copy(iodNavDataLink = true)
            )
            val def = replayConfig1FromOffset(offset, OsnmaConfig())

            assertEquals("offset=$offset base tagsFailed", 0, base.tagsFailed)
            assertEquals("offset=$offset iod tagsFailed", 0, iod.tagsFailed)
            assertEquals("offset=$offset default tagsFailed", 0, def.tagsFailed)
            assertNotNull("offset=$offset base ttfaf1", base.ttfaf1)
            assertNotNull("offset=$offset iod ttfaf1", iod.ttfaf1)
            assertNotNull("offset=$offset base ttfaf4", base.ttfaf4)
            assertNotNull("offset=$offset iod ttfaf4", iod.ttfaf4)
            assertTrue("offset=$offset iod ttfaf1 <= base", iod.ttfaf1!! <= base.ttfaf1!!)
            assertTrue("offset=$offset iod ttfaf4 <= base", iod.ttfaf4!! <= base.ttfaf4!!)
            assertTrue("offset=$offset def ttfaf1 <= base", def.ttfaf1!! <= base.ttfaf1)
            assertTrue("offset=$offset def ttfaf4 <= base", def.ttfaf4!! <= base.ttfaf4)
            assertTrue("offset=$offset iod tagsOk >= base", iod.tagsOk >= base.tagsOk)
            assertTrue("offset=$offset def tagsOk >= base", def.tagsOk >= base.tagsOk)
            assertTrue("offset=$offset iod tagsOk <= 1219", iod.tagsOk <= 1219)
            assertTrue("offset=$offset def tagsOk <= 1219", def.tagsOk <= 1219)

            // Offsets +2..+20 skip WT 2 (or WT 2 & 4) in SF_0 while retaining WT 1, 3, 5:
            // forward IOD link must save 30 s on TTFAF
            if (offset in 2..20) {
                assertTrue(
                    "offset=$offset faster TTFAF1 (base=${base.ttfaf1}, iod=${iod.ttfaf1})",
                    iod.ttfaf1 < base.ttfaf1
                )
                assertTrue(
                    "offset=$offset faster TTFAF4 (base=${base.ttfaf4}, iod=${iod.ttfaf4})",
                    iod.ttfaf4 < base.ttfaf4
                )
                assertTrue(
                    "offset=$offset expected iodForwardLinkedTags > 0",
                    iod.iodForwardLinkedTags > 0
                )
                fasterOffsets++
            }

            val d1 = base.ttfaf1 - iod.ttfaf1
            val d4 = base.ttfaf4 - iod.ttfaf4
            sb.appendLine(
                String.format(
                    "+%2ds   | %5ds   %5ds   -%2ds   | %5ds   %5ds   -%2ds   | %7d %7d %7d | %6d",
                    offset, base.ttfaf1, iod.ttfaf1, d1, base.ttfaf4, iod.ttfaf4, d4,
                    base.tagsOk, iod.tagsOk, def.tagsOk, iod.iodForwardLinkedTags
                )
            )
        }
        assertEquals(10, fasterOffsets)
        println(sb.toString())
    }

    private fun replayPhoneLog(
        resource: String,
        builtInKroots: List<BuiltInKroot>,
        config: OsnmaConfig
    ): ReplayMetrics {
        var firstGst: Gst? = null
        var ttfaf1: Long? = null
        var ttfaf4: Long? = null
        var lastTagsOk = 0
        val res = NavLogReplay.replay(
            resource = resource,
            builtInKroots = builtInKroots,
            config = config,
            onPage = { engine ->
                val now = engine.status().gst
                if (firstGst == null && now != null) firstGst = now
                val ok = engine.statistics.tagsOk
                if (ok > lastTagsOk && (ttfaf1 == null || ttfaf4 == null)) {
                    lastTagsOk = ok
                    val st = engine.status()
                    val count = st.authenticatedSatellites.size
                    val start = firstGst
                    val stGst = st.gst
                    if (start != null && stGst != null) {
                        val elapsed = stGst.totalSeconds - start.totalSeconds
                        if (ttfaf1 == null && count >= 1) ttfaf1 = elapsed
                        if (ttfaf4 == null && count >= 4) ttfaf4 = elapsed
                    }
                }
            }
        )
        val engine = res.engine
        val st = engine.status()
        val stats = engine.statistics
        val opt = engine.optimizationStatistics
        val start = firstGst
        val finalGst = st.gst
        if (start != null && finalGst != null) {
            val count = st.authenticatedSatellites.size
            val elapsed = finalGst.totalSeconds - start.totalSeconds
            if (ttfaf1 == null && count >= 1) ttfaf1 = elapsed
            if (ttfaf4 == null && count >= 4) ttfaf4 = elapsed
        }
        return ReplayMetrics(
            ttfaf1 = ttfaf1,
            ttfaf4 = ttfaf4,
            tagsOk = stats.tagsOk,
            tagsFailed = stats.tagsFailed,
            authSats = st.authenticatedSatellites.size,
            iodForwardLinkedTags = opt.iodForwardLinkedTags,
            wt5DeferredLinks = opt.wt5DeferredLinks
        )
    }

    @Test
    fun benchmark_realPhoneLogs_baselineVsIodLinkVsDefault() {
        val logs = listOf(
            "pixel8pro" to "/osnma/pixel8pro_gal_inav.txt",
            "pixel10proxl" to "/osnma/pixel10proxl_gal_inav.txt",
            "pixel11pro" to "/osnma/pixel11pro_gal_inav.txt",
            "pocom4pro5g" to "/osnma/pocom4pro5g_gal_inav.txt"
        )
        val modes = listOf(
            "signal" to emptyList(),
            "builtIn" to GalileoKeys.builtInKroots()
        )
        val configs = listOf(
            "BASELINE" to OsnmaConfig.BASELINE,
            "IOD_ONLY" to OsnmaConfig.BASELINE.copy(iodNavDataLink = true),
            "DEFAULT" to OsnmaConfig()
        )

        val sb = StringBuilder()
        sb.appendLine("=== Real Phone Log Replay Benchmark ===")
        sb.appendLine(
            String.format(
                "%-13s %-8s %-9s | %-6s %-6s %-8s %-7s %-6s %-6s",
                "Device", "Mode", "Config", "TagsOk", "Failed", "AuthSats",
                "TTFAF1", "FwdTag", "Wt5Def"
            )
        )

        for ((name, resource) in logs) {
            for ((modeName, kroots) in modes) {
                val results = configs.associate { (cfgName, cfg) ->
                    cfgName to replayPhoneLog(resource, kroots, cfg)
                }
                for ((cfgName, m) in results) {
                    assertEquals("$name/$modeName/$cfgName tagsFailed", 0, m.tagsFailed)
                    sb.appendLine(
                        String.format(
                            "%-13s %-8s %-9s | %6d %6d %8d %7s %6d %6d",
                            name, modeName, cfgName, m.tagsOk, m.tagsFailed, m.authSats,
                            m.ttfaf1?.let { "${it}s" } ?: "-",
                            m.iodForwardLinkedTags, m.wt5DeferredLinks
                        )
                    )
                }
                val base = results.getValue("BASELINE")
                val iod = results.getValue("IOD_ONLY")
                val def = results.getValue("DEFAULT")

                assertTrue("$name/$modeName iod authSats >= base", iod.authSats >= base.authSats)
                assertTrue("$name/$modeName def authSats >= base", def.authSats >= base.authSats)
                assertTrue("$name/$modeName iod tagsOk >= base", iod.tagsOk >= base.tagsOk)
                assertTrue("$name/$modeName def tagsOk >= base", def.tagsOk >= base.tagsOk)
                if (base.ttfaf1 != null) {
                    assertNotNull("$name/$modeName iod ttfaf1", iod.ttfaf1)
                    assertNotNull("$name/$modeName def ttfaf1", def.ttfaf1)
                    assertTrue(
                        "$name/$modeName iod ttfaf1 <= base",
                        iod.ttfaf1!! <= base.ttfaf1
                    )
                    assertTrue(
                        "$name/$modeName def ttfaf1 <= base",
                        def.ttfaf1!! <= base.ttfaf1
                    )
                }
            }
        }
        println(sb.toString())
    }

    companion object {
        private val config1Pages: List<TestVectors.Page> by lazy { TestVectors.configuration1() }

        private val config1Kroot: BuiltInKroot by lazy {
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
            for (p in config1Pages) {
                engine.feedPage(p.svn, p.gst, p.page)
                if (captured != null) break
            }
            requireNotNull(captured) { "Expected DSM-KROOT in configuration1 test vectors" }
        }

        private val config1StoredKey: StoredTeslaKey by lazy {
            val dsm = DsmKroot(config1Kroot.dsmKroot)
            val chain = TeslaChain.fromDsmKroot(dsm)!!
            val krootStart = Gst(dsm.krootWn, dsm.krootTowh * 3600)
            StoredTeslaKey(chain, dsm.kroot!!, krootStart.addSeconds(-30))
        }
    }
}
