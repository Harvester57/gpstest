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
package com.android.gpstest.util

import android.app.Application
import android.location.Location
import android.os.Build
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.android.gpstest.library.util.FormatUtils.toLog
import com.android.gpstest.library.util.SatelliteUtil.isBearingAccuracySupported
import com.android.gpstest.library.util.SatelliteUtil.isSpeedAccuracySupported
import com.android.gpstest.library.util.SatelliteUtil.isVerticalAccuracySupported
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config

/**
 * Robolectric unit tests for [Location.toLog] across pre-O (API 24), O..R (API 29), and S+ (API 31).
 */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [24, 29, 31], application = Application::class)
class FormatUtilsLocationTest {

    @Test
    fun locationToLog() {
        val l = Location("test")
        l.latitude = 45.34567899
        l.longitude = 12.45678901
        l.altitude = 56.2
        l.speed = 19.2f
        l.accuracy = 98.7f
        l.bearing = 100.1f
        l.time = 12345
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            l.speedAccuracyMetersPerSecond = 382.7f
            l.bearingAccuracyDegrees = 284.1f
            l.verticalAccuracyMeters = 583.4f
        }
        l.elapsedRealtimeNanos = 123456789

        // Fix,Provider,LatitudeDegrees,LongitudeDegrees,AltitudeMeters,SpeedMps,AccuracyMeters,BearingDegrees,UnixTimeMillis,SpeedAccuracyMps,BearingAccuracyDegrees,elapsedRealtimeNanos,VerticalAccuracyMeters,MockLocation
        if (l.isSpeedAccuracySupported() && l.isBearingAccuracySupported() && l.isVerticalAccuracySupported()) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                assertEquals(
                    "Fix,test,45.34567899,12.45678901,56.2,19.2,98.7,100.1,12345,382.7,284.1,123456789,583.4,0",
                    l.toLog(),
                )
            } else {
                assertEquals(
                    "Fix,test,45.34567899,12.45678901,56.2,19.2,98.7,100.1,12345,382.7,284.1,123456789,583.4,",
                    l.toLog(),
                )
            }
        } else {
            assertEquals(
                "Fix,test,45.34567899,12.45678901,56.2,19.2,98.7,100.1,12345,,,123456789,,",
                l.toLog(),
            )
        }
    }

    @Test
    fun locationToLog_NoExponentialNotation() {
        val l = Location("test")
        l.latitude = 0.00000000000000000001
        l.longitude = 0.00000000000000000001
        l.altitude = 0.00000000000000000001
        l.speed = 0.00000000000000000001f
        l.accuracy = 0.00000000000000000001f
        l.bearing = 0.00000000000000000001f
        l.time = 12345
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            l.speedAccuracyMetersPerSecond = 0.00000000000000000001f
            l.bearingAccuracyDegrees = 0.00000000000000000001f
            l.verticalAccuracyMeters = 0.00000000000000000001f
        }
        l.elapsedRealtimeNanos = 123456789

        // Fix,Provider,LatitudeDegrees,LongitudeDegrees,AltitudeMeters,SpeedMps,AccuracyMeters,BearingDegrees,UnixTimeMillis,SpeedAccuracyMps,BearingAccuracyDegrees,elapsedRealtimeNanos,VerticalAccuracyMeters,MockLocation
        if (l.isSpeedAccuracySupported() && l.isBearingAccuracySupported() && l.isVerticalAccuracySupported()) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                assertEquals(
                    "Fix,test,0.000000000000000000010,0.000000000000000000010,0.000000000000000000010,0.000000000000000000010,0.000000000000000000010,0.000000000000000000010,12345,0.000000000000000000010,0.000000000000000000010,123456789,0.000000000000000000010,0",
                    l.toLog(),
                )
            } else {
                assertEquals(
                    "Fix,test,0.000000000000000000010,0.000000000000000000010,0.000000000000000000010,0.000000000000000000010,0.000000000000000000010,0.000000000000000000010,12345,0.000000000000000000010,0.000000000000000000010,123456789,0.000000000000000000010,",
                    l.toLog(),
                )
            }
        } else {
            assertEquals(
                "Fix,test,0.000000000000000000010,0.000000000000000000010,0.000000000000000000010,0.000000000000000000010,0.000000000000000000010,0.000000000000000000010,12345,,,123456789,,",
                l.toLog(),
            )
        }
    }

    @Test
    fun locationToLog_MockLocation() {
        val l = Location("test")
        l.latitude = 45.34567899
        l.longitude = 12.45678901
        l.time = 12345
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            l.isMock = true
        }

        // Fix,Provider,LatitudeDegrees,LongitudeDegrees,AltitudeMeters,SpeedMps,AccuracyMeters,BearingDegrees,UnixTimeMillis,SpeedAccuracyMps,BearingAccuracyDegrees,elapsedRealtimeNanos,VerticalAccuracyMeters,MockLocation
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            assertEquals(
                "Fix,test,45.34567899,12.45678901,0.0,0.0,0.0,0.0,12345,,,0,,1",
                l.toLog(),
            )
        } else {
            assertEquals(
                "Fix,test,45.34567899,12.45678901,0.0,0.0,0.0,0.0,12345,,,0,,",
                l.toLog(),
            )
        }
    }
}
