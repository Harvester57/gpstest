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
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

class OsnmaKeyStoreNavDataTest {

    private val keys = OsnmaKeyStore.PrefKeys(
        merkleRoot = "osnma_merkle_root",
        revokedMerkleRoot = "osnma_revoked_merkle_root",
        publicKeys = "osnma_public_keys",
        teslaKey = "osnma_tesla_key",
        dsm = "osnma_dsm",
        navData = "osnma_nav_data"
    )

    private val sampleNavData =
        "11@1251.277200:42:" + "AA".repeat(68) + "A8" +
            ";12@1251.277200:77:" + "55".repeat(68) + "50"

    @Test
    fun saveNavData_andNavData_roundTrip() {
        val prefs = FakeSharedPreferences()
        val now = 1_700_000_000_000L

        assertNull(OsnmaKeyStore.navData(prefs, keys.navData, now))

        OsnmaKeyStore.saveNavData(prefs, keys.navData, sampleNavData, now)
        assertTrue(prefs.contains(keys.navData))
        assertEquals(sampleNavData, OsnmaKeyStore.navData(prefs, keys.navData, now))
        assertEquals(sampleNavData, OsnmaKeyStore.navData(prefs, keys.navData, now + 60_000L))

        OsnmaKeyStore.clearNavData(prefs, keys.navData)
        assertFalse(prefs.contains(keys.navData))
        assertNull(OsnmaKeyStore.navData(prefs, keys.navData, now + 60_000L))
    }

    @Test
    fun navData_fourHourExpiryBoundaries() {
        assertEquals(4 * 3600 * 1000L, OsnmaKeyStore.MAX_NAV_DATA_AGE_MILLIS)

        val prefs = FakeSharedPreferences()
        val savedAt = 1_700_000_000_000L
        OsnmaKeyStore.saveNavData(prefs, keys.navData, sampleNavData, savedAt)

        // Exact lower boundary: age == 0
        assertEquals(sampleNavData, OsnmaKeyStore.navData(prefs, keys.navData, savedAt))

        // Exact upper inclusive boundary: age == MAX_NAV_DATA_AGE_MILLIS (4 h)
        assertEquals(
            sampleNavData,
            OsnmaKeyStore.navData(
                prefs,
                keys.navData,
                savedAt + OsnmaKeyStore.MAX_NAV_DATA_AGE_MILLIS
            )
        )

        // One millisecond past 4 hours: expired
        assertNull(
            OsnmaKeyStore.navData(
                prefs,
                keys.navData,
                savedAt + OsnmaKeyStore.MAX_NAV_DATA_AGE_MILLIS + 1L
            )
        )

        // One millisecond in the future (clock jumped backwards): rejected
        assertNull(OsnmaKeyStore.navData(prefs, keys.navData, savedAt - 1L))
    }

    @Test
    fun navData_extremeTimestamps_areOverflowSafe() {
        val prefs = FakeSharedPreferences()

        // savedAt = Long.MIN_VALUE: subtraction overflows for non-negative now -> must reject
        OsnmaKeyStore.saveNavData(prefs, keys.navData, sampleNavData, Long.MIN_VALUE)
        assertNull(OsnmaKeyStore.navData(prefs, keys.navData, 0L))
        assertNull(OsnmaKeyStore.navData(prefs, keys.navData, Long.MAX_VALUE))
        assertEquals(sampleNavData, OsnmaKeyStore.navData(prefs, keys.navData, Long.MIN_VALUE))
        assertEquals(
            sampleNavData,
            OsnmaKeyStore.navData(
                prefs,
                keys.navData,
                Long.MIN_VALUE + OsnmaKeyStore.MAX_NAV_DATA_AGE_MILLIS
            )
        )
        assertNull(
            OsnmaKeyStore.navData(
                prefs,
                keys.navData,
                Long.MIN_VALUE + OsnmaKeyStore.MAX_NAV_DATA_AGE_MILLIS + 1L
            )
        )

        // Negative savedAt with Long.MAX_VALUE now: subtraction overflows negative -> must reject
        OsnmaKeyStore.saveNavData(prefs, keys.navData, sampleNavData, -10_000L)
        assertNull(OsnmaKeyStore.navData(prefs, keys.navData, Long.MAX_VALUE))

        // savedAt = Long.MAX_VALUE: future now < savedAt rejected, age 0 accepted
        OsnmaKeyStore.saveNavData(prefs, keys.navData, sampleNavData, Long.MAX_VALUE)
        assertNull(OsnmaKeyStore.navData(prefs, keys.navData, Long.MIN_VALUE))
        assertNull(OsnmaKeyStore.navData(prefs, keys.navData, 0L))
        assertEquals(sampleNavData, OsnmaKeyStore.navData(prefs, keys.navData, Long.MAX_VALUE))

        // Near Long.MAX_VALUE exact 4 h boundary
        val exact4h = Long.MAX_VALUE - OsnmaKeyStore.MAX_NAV_DATA_AGE_MILLIS
        OsnmaKeyStore.saveNavData(prefs, keys.navData, sampleNavData, exact4h)
        assertEquals(sampleNavData, OsnmaKeyStore.navData(prefs, keys.navData, Long.MAX_VALUE))

        OsnmaKeyStore.saveNavData(prefs, keys.navData, sampleNavData, exact4h - 1L)
        assertNull(OsnmaKeyStore.navData(prefs, keys.navData, Long.MAX_VALUE))
    }

    @Test
    fun saveNavData_emptyString_clearsPreference() {
        val prefs = FakeSharedPreferences()
        val now = 1_700_000_000_000L

        OsnmaKeyStore.saveNavData(prefs, keys.navData, sampleNavData, now)
        assertTrue(prefs.contains(keys.navData))

        OsnmaKeyStore.saveNavData(prefs, keys.navData, "", now + 1_000L)
        assertFalse(prefs.contains(keys.navData))
        assertNull(OsnmaKeyStore.navData(prefs, keys.navData, now + 1_000L))
    }

    @Test
    fun navData_malformedStoredValues_returnNull() {
        val prefs = FakeSharedPreferences()
        val now = 1_700_000_000_000L

        val malformedValues = listOf(
            "",
            "no-separator-at-all",
            "|$sampleNavData",
            "not-a-timestamp|$sampleNavData",
            "123.45|$sampleNavData",
            "$now|"
        )
        for (raw in malformedValues) {
            prefs.edit().putString(keys.navData, raw).apply()
            assertNull(
                "Expected null for malformed value: '$raw'",
                OsnmaKeyStore.navData(prefs, keys.navData, now)
            )
        }
    }

    @Test
    fun clear_removesNavDataAlongWithOtherKeys() {
        val prefs = FakeSharedPreferences()
        val now = 1_700_000_000_000L
        prefs.edit()
            .putString(keys.merkleRoot, "00".repeat(32))
            .putStringSet(keys.publicKeys, setOf("1|IMPORTED|" + "11".repeat(33)))
            .putString(keys.teslaKey, "stored-tesla-key")
            .putString(keys.dsm, "$now|0:0=1/" + "00".repeat(13))
            .putString("unrelated_pref", "keep-me")
            .apply()
        OsnmaKeyStore.saveNavData(prefs, keys.navData, sampleNavData, now)

        OsnmaKeyStore.clear(prefs, keys)

        assertFalse(prefs.contains(keys.publicKeys))
        assertFalse(prefs.contains(keys.merkleRoot))
        assertFalse(prefs.contains(keys.teslaKey))
        assertFalse(prefs.contains(keys.dsm))
        assertFalse(prefs.contains(keys.navData))
        assertNull(OsnmaKeyStore.navData(prefs, keys.navData, now))
        assertEquals("keep-me", prefs.getString("unrelated_pref", null))
    }

    @Test
    fun revokeAll_removesNavDataAndRecordsRevokedMerkleRoot() {
        val now = 1_700_000_000_000L

        // Case 1: built-in Merkle root (no imported merkleRoot stored)
        val builtInPrefs = FakeSharedPreferences()
        builtInPrefs.edit()
            .putStringSet(keys.publicKeys, setOf("2|BUILT_IN|" + "22".repeat(33)))
            .putString(keys.teslaKey, "stored-tesla-key")
            .putString(keys.dsm, "$now|0:0=1/" + "00".repeat(13))
            .apply()
        OsnmaKeyStore.saveNavData(builtInPrefs, keys.navData, sampleNavData, now)

        OsnmaKeyStore.revokeAll(builtInPrefs, keys)

        assertFalse(builtInPrefs.contains(keys.publicKeys))
        assertFalse(builtInPrefs.contains(keys.teslaKey))
        assertFalse(builtInPrefs.contains(keys.dsm))
        assertFalse(builtInPrefs.contains(keys.navData))
        assertNull(OsnmaKeyStore.navData(builtInPrefs, keys.navData, now))
        assertEquals(
            OsnmaKeyStore.GALILEO_MERKLE_ROOT,
            builtInPrefs.getString(keys.revokedMerkleRoot, null)
        )

        // Case 2: imported custom Merkle root is kept and recorded as revoked
        val customRoot = "AB".repeat(32)
        val importedPrefs = FakeSharedPreferences()
        importedPrefs.edit()
            .putString(keys.merkleRoot, customRoot)
            .putStringSet(keys.publicKeys, setOf("1|IMPORTED|" + "33".repeat(33)))
            .putString(keys.teslaKey, "stored-tesla-key")
            .putString(keys.dsm, "$now|0:0=1/" + "00".repeat(13))
            .apply()
        OsnmaKeyStore.saveNavData(importedPrefs, keys.navData, sampleNavData, now)

        OsnmaKeyStore.revokeAll(importedPrefs, keys)

        assertFalse(importedPrefs.contains(keys.publicKeys))
        assertFalse(importedPrefs.contains(keys.teslaKey))
        assertFalse(importedPrefs.contains(keys.dsm))
        assertFalse(importedPrefs.contains(keys.navData))
        assertNull(OsnmaKeyStore.navData(importedPrefs, keys.navData, now))
        assertEquals(customRoot, importedPrefs.getString(keys.merkleRoot, null))
        assertEquals(customRoot, importedPrefs.getString(keys.revokedMerkleRoot, null))
    }

    @Test
    fun doNotTranslateXml_declaresNavDataPrefKey() {
        val candidates = listOf(
            File("src/main/res/values", "do_not_translate.xml"),
            File("library/src/main/res/values", "do_not_translate.xml")
        )
        val file = candidates.firstOrNull { it.isFile }
            ?: error(
                "Missing do_not_translate.xml. Looked in ${candidates.joinToString { it.path }} " +
                    "from ${File(".").absolutePath}"
            )
        val factory = DocumentBuilderFactory.newInstance()
        factory.isNamespaceAware = false
        val doc = factory.newDocumentBuilder().parse(file)
        val nodes = doc.getElementsByTagName("string")
        var value: String? = null
        for (i in 0 until nodes.length) {
            val el = nodes.item(i) as Element
            if (el.getAttribute("name") == "pref_key_osnma_nav_data") {
                value = el.textContent.trim()
                break
            }
        }
        assertEquals("osnma_nav_data", value)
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
                    data[k] = v
                    changed.add(k)
                }
                for (listener in listeners.toList()) {
                    for (k in changed) {
                        listener.onSharedPreferenceChanged(this@FakeSharedPreferences, k)
                    }
                }
            }
        }
    }
}
