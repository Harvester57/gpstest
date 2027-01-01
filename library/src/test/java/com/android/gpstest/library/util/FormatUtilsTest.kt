/*
 * Copyright (C) 2021-2026 Sean J. Barbeau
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

import com.android.gpstest.library.model.GnssType
import com.android.gpstest.library.model.Orientation
import com.android.gpstest.library.model.SatelliteStatus
import com.android.gpstest.library.util.FormatUtils.toLog
import org.junit.Assert.assertEquals
import org.junit.Test

class FormatUtilsTest {

    /**
     * Test writing array of doubles to String (for serializing GnssAntennaInfo)
     */
    @Test
    fun testSerializeDoubleArray() {
        val data = arrayOf(
            doubleArrayOf(11.22, 33.44, 55.66, 77.88),
            doubleArrayOf(10.2, 30.4, 50.6, 70.8),
            doubleArrayOf(12.2, 34.4, 56.6, 78.8),
        )

        val expected = "[11.22 33.44 55.66 77.88; 10.2 30.4 50.6 70.8; 12.2 34.4 56.6 78.8]"
        assertEquals(expected, IOUtils.serialize(data))
    }

    @Test
    fun testSatelliteToLog() {
        val unixTimeMillis = 0L
        val signalCount = 25
        val signalIndex = 0

        val gpsL1 = SatelliteStatus(
            10,
            GnssType.NAVSTAR,
            35.00f,
            hasAlmanac = true,
            hasEphemeris = true,
            usedInFix = true,
            elevationDegrees = 57.00f,
            azimuthDegrees = 136.00f,
        )
        gpsL1.hasCarrierFrequency = true
        gpsL1.carrierFrequencyHz = 1575420032.0
        gpsL1.hasBasebandCn0DbHz = true
        gpsL1.basebandCn0DbHz = 30.0f
        assertEquals(
            "Status,0,25,0,1,10,1575420032,35.0,136.0,57.0,1,1,1,30.0",
            gpsL1.toLog(unixTimeMillis, signalCount, signalIndex),
        )
    }

    @Test
    fun testOrientationToLog() {
        val currentTime = 1234L
        val timeAtBoot = 1000L

        assertEquals(
            "OrientationDeg,244,10000000,44444.44444,5555.5555,6666.66666",
            Orientation(10000000, doubleArrayOf(44444.44444, 5555.5555, 6666.66666)).toLog(
                currentTime,
                timeAtBoot,
            ),
        )
    }

    @Test
    fun testFloatAndDoubleToLog() {
        assertEquals("", Float.NaN.toLog())
        assertEquals("", Float.POSITIVE_INFINITY.toLog())
        assertEquals("", Float.NEGATIVE_INFINITY.toLog())
        assertEquals("1.23", 1.23f.toLog())

        assertEquals("", Double.NaN.toLog())
        assertEquals("", Double.POSITIVE_INFINITY.toLog())
        assertEquals("", Double.NEGATIVE_INFINITY.toLog())
        assertEquals("1.23", 1.23.toLog())
    }
}
