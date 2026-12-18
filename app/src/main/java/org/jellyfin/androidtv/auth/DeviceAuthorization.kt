package org.jellyfin.androidtv.auth

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import java.net.HttpURLConnection
import java.net.URI
import java.net.URLEncoder
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

/** RFC 9728 discovery and RFC 8628 device authorization. No client secret or refresh token is stored. */
class DeviceAuthorization private constructor(
	val resource: String,
	private val clientId: String,
	private val scope: String,
	private val deviceEndpoint: URI,
	private val tokenEndpoint: URI,
) {
	companion object {
		private const val TIMEOUT_MS = 10000
		private const val MAX_RESPONSE_BYTES = 1024 * 1024
		private const val DEFAULT_INTERVAL = 5L

		private fun https(value: String, identifier: Boolean = false) = URI(value).also {
			require(it.scheme == "https" && it.host != null && it.userInfo == null && it.fragment == null)
			require(!identifier || it.query == null)
		}

		private fun URI.wellKnown(name: String) =
			URI("https://$rawAuthority/.well-known/$name" + rawPath.removeSuffix("/"))

		private fun JsonObject.field(key: String) = getValue(key).jsonPrimitive.content.also { require(it.isNotBlank()) }

		suspend fun discover(address: String): DeviceAuthorization {
			val resource = address.removeSuffix("/")
			val base = https(resource, true)
			val metadata = request(base.wellKnown("oauth-protected-resource"))
			require(metadata.field("resource") == resource)
			val client = metadata.getValue("jellyfin_client_ids").jsonObject.field("androidtv")
			val issuer = metadata.getValue("authorization_servers").jsonArray.first().jsonPrimitive.content
			val issuerBase = https(issuer, true)
			val provider = try {
				request(URI(issuer.removeSuffix("/") + "/.well-known/openid-configuration"))
			} catch (_: MissingEndpoint) {
				request(issuerBase.wellKnown("oauth-authorization-server"))
			}
			require(provider.field("issuer") == issuer)
			val scopes = metadata.getValue("scopes_supported").jsonArray.joinToString(" ") { it.jsonPrimitive.content }
			require(scopes.isNotBlank())
			return DeviceAuthorization(
				resource, client, scopes,
				https(provider.field("device_authorization_endpoint")),
				https(provider.field("token_endpoint")),
			)
		}

		private class MissingEndpoint : Exception()

		private suspend fun request(
			endpoint: URI,
			form: Map<String, String>? = null,
			json: JsonObject? = null,
			bearer: String? = null,
		) = withContext(Dispatchers.IO) {
			val connection = endpoint.toURL().openConnection() as HttpURLConnection
			try {
				connection.instanceFollowRedirects = false
				connection.useCaches = false
				connection.connectTimeout = TIMEOUT_MS
				connection.readTimeout = TIMEOUT_MS
				if (bearer != null) connection.setRequestProperty("Authorization", "Bearer $bearer")
				val body = json?.toString() ?: form?.entries?.joinToString("&") {
					it.key + "=" + URLEncoder.encode(it.value, "UTF-8")
				}
				if (body != null) {
					connection.requestMethod = "POST"
					connection.doOutput = true
					connection.setRequestProperty("Content-Type", if (json != null) "application/json" else "application/x-www-form-urlencoded")
					connection.outputStream.use { it.write(body.toByteArray()) }
				}
				val status = connection.responseCode
				val source = when {
					status == HttpURLConnection.HTTP_NOT_FOUND -> throw MissingEndpoint()
					status == HttpURLConnection.HTTP_OK -> connection.inputStream
					status == HttpURLConnection.HTTP_BAD_REQUEST && form != null -> requireNotNull(connection.errorStream)
					else -> error("OAuth request failed")
				}
				val text = source.bufferedReader().use { reader ->
					val buffer = CharArray(DEFAULT_BUFFER_SIZE)
					buildString {
						while (true) {
							val count = reader.read(buffer)
							if (count < 0) break
							require(length + count <= MAX_RESPONSE_BYTES)
							append(buffer, 0, count)
						}
					}
				}
				Json.parseToJsonElement(text).jsonObject.also {
					require(status == HttpURLConnection.HTTP_OK || "error" in it)
				}
			} finally {
				connection.disconnect()
			}
		}
	}

	suspend fun signIn(
		app: String,
		version: String,
		deviceId: String,
		deviceName: String,
		showCode: (String, String) -> Unit,
	): JsonObject {
		val client = mapOf("client_id" to clientId, "resource" to resource)
		val device = request(deviceEndpoint, client + ("scope" to scope))
		val poll = client + mapOf(
			"grant_type" to "urn:ietf:params:oauth:grant-type:device_code",
			"device_code" to device.field("device_code"),
		)
		var interval = (device["interval"]?.jsonPrimitive?.content?.toLong() ?: DEFAULT_INTERVAL).seconds
		val expires = TimeSource.Monotonic.markNow() + device.field("expires_in").toLong().seconds
		require(interval.isPositive() && !expires.hasPassedNow())
		showCode(https(device.field("verification_uri")).toString(), device.field("user_code"))

		while (!expires.hasPassedNow()) {
			delay(minOf(interval, -expires.elapsedNow()))
			if (expires.hasPassedNow()) break
			val result = request(tokenEndpoint, poll)
			when (result["error"]?.jsonPrimitive?.content) {
				"authorization_pending" -> continue
				"slow_down" -> interval += DEFAULT_INTERVAL.seconds
				null -> {
					require(!expires.hasPassedNow() && result.field("token_type").equals("Bearer", ignoreCase = true))
					currentCoroutineContext().ensureActive()
					val login = buildJsonObject {
						put("Platform", "androidtv")
						put("App", app)
						put("AppVersion", version)
						put("DeviceId", deviceId)
						put("DeviceName", deviceName)
						result["id_token"]?.let { put("IdToken", it) }
					}
					return request(URI("$resource/Users/AuthenticateWithOAuth"), json = login, bearer = result.field("access_token"))
				}
				else -> error("Device authorization failed")
			}
		}
		error("Device authorization expired")
	}
}
