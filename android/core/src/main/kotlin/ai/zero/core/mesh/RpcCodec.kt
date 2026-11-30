package ai.zero.core.mesh

import ai.zero.core.model.ZeroError
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/**
 * JSON RPC envelope carried as UTF-8 inside one mesh data stream.
 *
 * Request:  {"id":"...","method":"sessions.list","params":{...}}
 * Response: {"id":"...","result":...} or {"id":"...","error":{"code":"...","message":"..."}}
 * Event:    {"event":"transcript.entry","params":{...}}
 */
sealed interface RpcMessage {
    data class Request(val id: String, val method: String, val params: JsonObject) : RpcMessage
    data class Result(val id: String, val result: JsonElement) : RpcMessage
    data class Failure(val id: String, val code: String, val message: String) : RpcMessage
    data class Event(val event: String, val params: JsonObject) : RpcMessage
}

object RpcCodec {
    private val json = Json

    fun request(id: String, method: String, params: JsonObject = JsonObject(emptyMap())): ByteArray =
        buildJsonObject {
            put("id", id)
            put("method", method)
            put("params", params)
        }.toString().toByteArray(Charsets.UTF_8)

    fun result(id: String, result: JsonElement): ByteArray =
        buildJsonObject {
            put("id", id)
            put("result", result)
        }.toString().toByteArray(Charsets.UTF_8)

    fun error(id: String, code: String, message: String): ByteArray =
        buildJsonObject {
            put("id", id)
            put("error", buildJsonObject { put("code", code); put("message", message) })
        }.toString().toByteArray(Charsets.UTF_8)

    fun parse(bytes: ByteArray): RpcMessage? {
        val element = try {
            json.parseToJsonElement(bytes.toString(Charsets.UTF_8))
        } catch (_: Exception) {
            return null
        }
        val obj = element as? JsonObject ?: return null
        val event = obj["event"].asText()
        if (event != null) {
            val params = obj["params"] as? JsonObject ?: JsonObject(emptyMap())
            return RpcMessage.Event(event, params)
        }
        val id = obj["id"].asText() ?: return null
        val error = obj["error"] as? JsonObject
        if (error != null) {
            val code = error["code"].asText() ?: ZeroError.PROTOCOL
            val message = error["message"].asText() ?: "mesh RPC failed"
            return RpcMessage.Failure(id, code, message)
        }
        val method = obj["method"].asText()
        if (method != null) {
            val params = obj["params"] as? JsonObject ?: JsonObject(emptyMap())
            return RpcMessage.Request(id, method, params)
        }
        val result = obj["result"] ?: return null
        return RpcMessage.Result(id, result)
    }
}

fun JsonElement?.asText(): String? = (this as? JsonPrimitive)?.takeIf { it.isString }?.content
fun JsonObject.string(name: String): String? = this[name].asText()
fun JsonObject.long(name: String): Long? = this[name].asText()?.toLongOrNull()
fun JsonObject.int(name: String): Int? = this[name].asText()?.toIntOrNull()
fun JsonObject.bool(name: String): Boolean? = this[name].asText()?.toBooleanStrictOrNull()
fun JsonObject.obj(name: String): JsonObject? = this[name] as? JsonObject
fun JsonObject.array(name: String): JsonArray? = this[name] as? JsonArray

/**
 * The raw content of any primitive — string, number, or boolean. The Rust host
 * answers with real JSON numbers and booleans (for example `"port":47654`),
 * so wire-adaptation code must read them without demanding a quoted string.
 */
fun JsonObject.prim(name: String): String? = (this[name] as? JsonPrimitive)?.content
