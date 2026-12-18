package com.example.dmsauth

import android.os.Bundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.widget.Button
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import okhttp3.*
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.io.IOException
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

class MainActivity : AppCompatActivity() {

    private val KEY_ALIAS = "dms_fingerprint_only_key"
    private val TAILSCALE_SERVER_URL = "http://100.98.227.77:5000" // Replace with your PC Tailscale IP
    private val client = OkHttpClient()

    private lateinit var statusText: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        statusText = findViewById(R.id.statusText)
        findViewById<Button>(R.id.enrollBtn).setOnClickListener { enrollHardwareKey() }
        findViewById<Button>(R.id.authBtn).setOnClickListener { startChallengeAndSign() }
    }

    private fun enrollHardwareKey() {
        val biometricManager = BiometricManager.from(this)
        if (biometricManager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            != BiometricManager.BIOMETRIC_SUCCESS
        ) {
            statusText.text = "Error: No strong fingerprint enrolled."
            return
        }

        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            .setInvalidatedByBiometricEnrollment(true)
            .build()

        kpg.initialize(spec)
        val keyPair = kpg.generateKeyPair()
        val pubKeyB64 = Base64.encodeToString(keyPair.public.encoded, Base64.NO_WRAP)

        val json = JSONObject().put("public_key", pubKeyB64).toString()
        val req = Request.Builder()
            .url("$TAILSCALE_SERVER_URL/enroll")
            .post(json.toRequestBody("application/json".toMediaType()))
            .build()

        client.newCall(req).enqueue(object : Callback {
            override fun onFailure(call: Call, e: IOException) {
                runOnUiThread { statusText.text = "Enroll failed: ${e.message}" }
            }
            override fun onResponse(call: Call, response: Response) {
                runOnUiThread {
                    statusText.text = if (response.isSuccessful) {
                        "Hardware key enrolled!"
                    } else {
                        "Server rejected enroll: ${response.code}"
                    }
                }
            }
        })
    }

    private fun startChallengeAndSign() {
        val req = Request.Builder().url("$TAILSCALE_SERVER_URL/challenge").get().build()
        client.newCall(req).enqueue(object : Callback {
            override fun onFailure(call: Call, e: IOException) {
                runOnUiThread { statusText.text = "Cannot reach PC: ${e.message}" }
            }
            override fun onResponse(call: Call, response: Response) {
                val body = response.body?.string() ?: return
                val challenge = JSONObject(body).getString("challenge")
                runOnUiThread { showFingerprintPrompt(challenge) }
            }
        })
    }

    private fun showFingerprintPrompt(challengeB64: String) {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val privateKey = keyStore.getKey(KEY_ALIAS, null) as? PrivateKey ?: run {
            statusText.text = "No key found. Tap Enroll first."
            return
        }

        val signature = Signature.getInstance("SHA256withECDSA").apply {
            initSign(privateKey)
        }

        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val cryptoSig = result.cryptoObject?.signature ?: return
                    cryptoSig.update(Base64.decode(challengeB64, Base64.NO_WRAP))
                    val sigB64 = Base64.encodeToString(cryptoSig.sign(), Base64.NO_WRAP)
                    sendSignatureToServer(challengeB64, sigB64)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    statusText.text = "Blocked ($errorCode): $errString"
                }

                override fun onAuthenticationFailed() {
                    statusText.text = "Fingerprint not recognized."
                }
            }
        )

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle("DMS Check-In")
            .setSubtitle("Scan fingerprint to sign (PIN disabled)")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButtonText("Cancel")
            .build()

        prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(signature))
    }

    private fun sendSignatureToServer(challengeB64: String, sigB64: String) {
        val json = JSONObject()
            .put("challenge", challengeB64)
            .put("signature", sigB64)
            .toString()

        val req = Request.Builder()
            .url("$TAILSCALE_SERVER_URL/verify")
            .post(json.toRequestBody("application/json".toMediaType()))
            .build()

        client.newCall(req).enqueue(object : Callback {
            override fun onFailure(call: Call, e: IOException) {
                runOnUiThread { statusText.text = "Verify failed: ${e.message}" }
            }
            override fun onResponse(call: Call, response: Response) {
                runOnUiThread {
                    statusText.text = if (response.isSuccessful) {
                        "Verified! Check-in accepted."
                    } else {
                        "Rejected (${response.code})"
                    }
                }
            }
        })
    }
}
