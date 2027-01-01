/*
 * Copyright (C) 2019-2026 Sean J. Barbeau (sjbarbeau@gmail.com)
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
package com.android.gpstest.library.util

import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.util.Locale

class LocationUtilsTest {

    private lateinit var originalLocale: Locale

    @Before
    fun setUp() {
        originalLocale = Locale.getDefault()
    }

    @After
    fun tearDown() {
        Locale.setDefault(originalLocale)
    }

    /**
     * Test validate latitude
     */
    @Test
    fun testIsValidLatitude() {
        // Test English
        Locale.setDefault(Locale.US)

        // Good latitudes
        assertTrue(LocationUtils.isValidLatitude("0.0"))
        assertTrue(LocationUtils.isValidLatitude("1"))
        assertTrue(LocationUtils.isValidLatitude("-82.0"))
        assertTrue(LocationUtils.isValidLatitude("-90.0"))
        assertTrue(LocationUtils.isValidLatitude("82.0"))
        assertTrue(LocationUtils.isValidLatitude("90.0"))

        // Bad latitudes
        assertFalse(LocationUtils.isValidLatitude("NaN"))
        assertFalse(LocationUtils.isValidLatitude("abcd"))
        assertFalse(LocationUtils.isValidLatitude("-90.1"))
        assertFalse(LocationUtils.isValidLatitude("90.1"))

        // Test German
        Locale.setDefault(Locale.GERMANY)

        // Good latitudes
        assertTrue(LocationUtils.isValidLatitude("0,0"))
        assertTrue(LocationUtils.isValidLatitude("1"))
        assertTrue(LocationUtils.isValidLatitude("-82,0"))
        assertTrue(LocationUtils.isValidLatitude("-90,0"))
        assertTrue(LocationUtils.isValidLatitude("82,0"))
        assertTrue(LocationUtils.isValidLatitude("90,0"))

        // Bad latitudes
        assertFalse(LocationUtils.isValidLatitude("NaN"))
        assertFalse(LocationUtils.isValidLatitude("abcd"))
        assertFalse(LocationUtils.isValidLatitude("-90,1"))
        assertFalse(LocationUtils.isValidLatitude("90,1"))
    }

    /**
     * Test validate longitude
     */
    @Test
    fun testIsValidLongitude() {
        // Test English
        Locale.setDefault(Locale.US)

        // Good longitudes
        assertTrue(LocationUtils.isValidLongitude("0.0"))
        assertTrue(LocationUtils.isValidLongitude("1"))
        assertTrue(LocationUtils.isValidLongitude("-82.0"))
        assertTrue(LocationUtils.isValidLongitude("-90.0"))
        assertTrue(LocationUtils.isValidLongitude("82.0"))
        assertTrue(LocationUtils.isValidLongitude("90.0"))
        assertTrue(LocationUtils.isValidLongitude("-90.1"))
        assertTrue(LocationUtils.isValidLongitude("90.1"))
        assertTrue(LocationUtils.isValidLongitude("-180.0"))
        assertTrue(LocationUtils.isValidLongitude("180.0"))

        // Bad longitudes
        assertFalse(LocationUtils.isValidLongitude("abcd"))
        assertFalse(LocationUtils.isValidLongitude("-180.1"))
        assertFalse(LocationUtils.isValidLongitude("180.1"))

        // Test German
        Locale.setDefault(Locale.GERMANY)

        // Good longitudes
        assertTrue(LocationUtils.isValidLongitude("0,0"))
        assertTrue(LocationUtils.isValidLongitude("1"))
        assertTrue(LocationUtils.isValidLongitude("-82,0"))
        assertTrue(LocationUtils.isValidLongitude("-90,0"))
        assertTrue(LocationUtils.isValidLongitude("82,0"))
        assertTrue(LocationUtils.isValidLongitude("90,0"))
        assertTrue(LocationUtils.isValidLongitude("-90,1"))
        assertTrue(LocationUtils.isValidLongitude("90,1"))
        assertTrue(LocationUtils.isValidLongitude("-180,0"))
        assertTrue(LocationUtils.isValidLongitude("180,0"))

        // Bad longitudes
        assertFalse(LocationUtils.isValidLongitude("abcd"))
        assertFalse(LocationUtils.isValidLongitude("-180,1"))
        assertFalse(LocationUtils.isValidLongitude("180,1"))
    }

    /**
     * Test validate altitude
     */
    @Test
    fun testIsValidAltitude() {
        // Test English
        Locale.setDefault(Locale.US)

        // Good altitudes
        assertTrue(LocationUtils.isValidAltitude("0.0"))
        assertTrue(LocationUtils.isValidAltitude("1"))
        assertTrue(LocationUtils.isValidAltitude("-10.0"))
        assertTrue(LocationUtils.isValidAltitude("10.0"))
        assertTrue(LocationUtils.isValidAltitude("1000.0"))
        assertTrue(LocationUtils.isValidAltitude("-1000.0"))

        // Bad altitudes
        assertFalse(LocationUtils.isValidAltitude("abcd"))

        // Test German
        Locale.setDefault(Locale.GERMANY)

        // Good altitudes
        assertTrue(LocationUtils.isValidAltitude("0,0"))
        assertTrue(LocationUtils.isValidAltitude("1"))
        assertTrue(LocationUtils.isValidAltitude("-10,0"))
        assertTrue(LocationUtils.isValidAltitude("10,0"))
        assertTrue(LocationUtils.isValidAltitude("1000,0"))
        assertTrue(LocationUtils.isValidAltitude("-1000,0"))

        // Bad altitudes
        assertFalse(LocationUtils.isValidAltitude("abcd"))
    }
}
