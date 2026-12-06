package com.lauriewired.ghidramcp.http;

import java.lang.reflect.Type;
import java.util.List;
import java.util.Map;

import com.google.gson.reflect.TypeToken;
import com.lauriewired.ghidramcp.core.EmulationOperations.MemoryInput;
import com.lauriewired.ghidramcp.core.EmulationOperations.MemoryRange;
import com.lauriewired.ghidramcp.core.EmulationOperations.Params;

/** Reads the parameters of the emulate_function endpoint from a request. */
final class EmulationRequest {

	private static final Type STRING_MAP = new TypeToken<Map<String, String>>() {}.getType();
	private static final Type STRING_LIST = new TypeToken<List<String>>() {}.getType();
	private static final Type MEMORY_INPUTS = new TypeToken<List<MemoryInput>>() {}.getType();
	private static final Type MEMORY_RANGES = new TypeToken<List<MemoryRange>>() {}.getType();

	private EmulationRequest() {
	}

	static Params params(Request q) {
		return new Params(q.required("address"), q.optional("end"), q.optional("mode"),
			q.json("registers", STRING_MAP), q.json("memory", MEMORY_INPUTS),
			q.optionalInt("stack_size"), q.optionalInt("max_steps"), q.json("stop_at", STRING_LIST),
			q.json("read_registers", STRING_LIST), q.json("read_memory", MEMORY_RANGES),
			q.bool("trace", false), q.bool("skip_calls", false), q.optional("call_return_value"),
			q.optionalInt("timeout_seconds"));
	}
}
