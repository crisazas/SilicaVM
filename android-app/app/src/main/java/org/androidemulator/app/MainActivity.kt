// SPDX-License-Identifier: GPL-3.0-only
package org.androidemulator.app

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import org.androidemulator.app.ui.MainScreen
import org.androidemulator.app.ui.theme.AndroidEmulatorTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            AndroidEmulatorTheme {
                MainScreen()
            }
        }
    }
}
