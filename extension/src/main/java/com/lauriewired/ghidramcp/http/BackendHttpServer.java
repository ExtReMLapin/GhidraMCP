package com.lauriewired.ghidramcp.http;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.lang.reflect.Type;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import com.google.gson.reflect.TypeToken;
import com.lauriewired.ghidramcp.core.AnalysisOperations;
import com.lauriewired.ghidramcp.core.AnnotationOperations;
import com.lauriewired.ghidramcp.core.AssemblerOperations;
import com.lauriewired.ghidramcp.core.CodeOperations;
import com.lauriewired.ghidramcp.core.DataTypeOperations;
import com.lauriewired.ghidramcp.core.EmulationOperations;
import com.lauriewired.ghidramcp.core.GhidraAnalysisService;
import com.lauriewired.ghidramcp.core.InstructionOperations;
import com.lauriewired.ghidramcp.core.McpException;
import com.lauriewired.ghidramcp.core.MemoryMapOperations;
import com.lauriewired.ghidramcp.core.Model.FieldSpec;
import com.lauriewired.ghidramcp.core.ProgramProvider;
import com.lauriewired.ghidramcp.core.UndoOperations;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import ghidra.framework.Application;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;

/**
 * Loopback-only HTTP backend used by the ghidra-mcp Python server. Requests are handled one at a
 * time on a dedicated thread.
 */
public final class BackendHttpServer {

	public static final String VERSION = "2.3.0";

	private static final Set<String> ALLOWED_HOSTS = Set.of("127.0.0.1", "localhost", "[::1]");

	private static final Type FIELD_LIST = new TypeToken<List<FieldSpec>>() {}.getType();
	private static final Type STRING_LIST = new TypeToken<List<String>>() {}.getType();
	private static final Type ENUM_VALUES = new TypeToken<LinkedHashMap<String, Long>>() {}.getType();

	@FunctionalInterface
	private interface Handler {
		Object handle(Request request, Program program);
	}

	private record Route(String method, boolean needsProgram, Handler handler) {
	}

	private final ProgramProvider provider;
	private final GhidraAnalysisService service;
	private final DataTypeOperations dataTypes;
	private final CodeOperations code;
	private final EmulationOperations emulation = new EmulationOperations();
	private final UndoOperations undo;
	private final MemoryMapOperations memoryMap;
	private final InstructionOperations instructions;
	private final AnnotationOperations annotations;
	private final AssemblerOperations assembler;
	private final AnalysisOperations analysis;
	private final Map<String, Route> routes = new LinkedHashMap<>();
	private HttpServer server;
	private ExecutorService executor;

	public BackendHttpServer(ProgramProvider provider) {
		this.provider = provider;
		this.service = new GhidraAnalysisService(provider::runWrite);
		this.dataTypes = new DataTypeOperations(provider::runWrite);
		this.code = new CodeOperations(provider::runWrite);
		this.undo = new UndoOperations(provider::runWrite);
		this.memoryMap = new MemoryMapOperations(provider::runWrite);
		this.instructions = new InstructionOperations();
		this.annotations = new AnnotationOperations(provider::runWrite);
		this.assembler = new AssemblerOperations(provider::runWrite);
		this.analysis = new AnalysisOperations(provider::runWrite);
		registerRoutes();
		registerRoutesBatch2();
	}

	/** Starts listening on 127.0.0.1. Pass port 0 to pick a free port. */
	public synchronized void start(int port) throws IOException {
		stop();
		server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 0);
		server.createContext("/", this::dispatch);
		executor = Executors.newSingleThreadExecutor(r -> {
			Thread t = new Thread(r, "GhidraMCP-HTTP");
			t.setDaemon(true);
			return t;
		});
		server.setExecutor(executor);
		server.start();
		Msg.info(this, "GhidraMCP backend listening on 127.0.0.1:" + getPort());
	}

	public synchronized int getPort() {
		return server != null ? server.getAddress().getPort() : -1;
	}

	public synchronized void stop() {
		if (server != null) {
			server.stop(1);
			server = null;
		}
		if (executor != null) {
			executor.shutdownNow();
			executor = null;
		}
	}

	private void registerRoutes() {
		TaskMonitor monitor = TaskMonitor.DUMMY;

		routes.put("/health", new Route("GET", false, (q, p) -> health(p)));
		get("/program_info", (q, p) -> service.getProgramInfo(p));

		get("/functions", (q, p) -> service.listFunctions(p, q.optional("filter"), q.offset(), q.limit(100)));
		get("/classes", (q, p) -> service.listClasses(p, q.offset(), q.limit(100)));
		get("/namespaces", (q, p) -> service.listNamespaces(p, q.offset(), q.limit(100)));
		get("/segments", (q, p) -> service.listSegments(p, q.offset(), q.limit(100)));
		get("/imports", (q, p) -> service.listImports(p, q.offset(), q.limit(100)));
		get("/exports", (q, p) -> service.listExports(p, q.offset(), q.limit(100)));
		get("/data", (q, p) -> service.listDefinedData(p, q.offset(), q.limit(100)));
		get("/strings", (q, p) -> service.listStrings(p, q.optional("filter"), q.offset(), q.limit(200)));

		get("/function", (q, p) -> service.getFunction(p, q.required("address")));
		get("/current_address", (q, p) -> Map.of("address", currentAddress().toString()));
		get("/current_function", (q, p) -> service.getFunctionContaining(p, currentAddress()));
		get("/decompile", (q, p) -> service.decompileByName(p, q.required("name"), monitor));
		get("/decompile_function", (q, p) -> service.decompileByAddress(p, q.required("address"), monitor));
		get("/disassemble_function", (q, p) -> service.disassemble(p, q.required("address"), q.offset(), q.limit(500)));

		get("/disassemble_range", (q, p) -> service.disassembleRange(p, q.required("start"), q.optional("end"), q.optionalInt("length"), q.offset(), q.limit(500)));

		get("/xrefs_to", (q, p) -> service.getXrefsTo(p, q.required("address"), q.offset(), q.limit(100)));
		get("/xrefs_from", (q, p) -> service.getXrefsFrom(p, q.required("address"), q.offset(), q.limit(100)));
		get("/function_xrefs", (q, p) -> service.getFunctionXrefs(p, q.optional("name"), q.optional("address"), q.offset(), q.limit(100)));
		get("/function_calls", (q, p) -> service.getFunctionCalls(p, q.required("address"), q.optional("direction"), q.offset(), q.limit(100)));
		get("/read_memory", (q, p) -> service.readMemory(p, q.required("address"), q.intParam("length", 64)));
		get("/get_bytes", (q, p) -> service.getBytes(p, q.required("address"), q.intParam("length", 64)));
		get("/search_bytes", (q, p) -> service.searchBytes(p, q.present("pattern"), q.optional("start"), q.optional("end"), q.offset(), q.limit(100)));

		post("/rename_function", (q, p) -> service.renameFunctionByName(p, q.required("old_name"), q.required("new_name")));
		post("/rename_function_by_address", (q, p) -> service.renameFunctionByAddress(p, q.required("function_address"), q.required("new_name")));
		post("/rename_data", (q, p) -> service.renameData(p, q.required("address"), q.required("new_name")));
		post("/rename_variable", (q, p) -> service.renameVariable(p, q.optional("function_name"), q.optional("function_address"), q.required("old_name"), q.required("new_name"), monitor));
		post("/write_bytes", (q, p) -> service.writeBytes(p, q.required("address"), q.present("bytes"), q.optional("expected")));
		post("/set_decompiler_comment", (q, p) -> service.setComment(p, q.required("address"), q.present("comment"), CommentType.PRE));
		post("/set_disassembly_comment", (q, p) -> service.setComment(p, q.required("address"), q.present("comment"), CommentType.EOL));
		post("/set_function_prototype", (q, p) -> service.setFunctionPrototype(p, q.required("function_address"), q.required("prototype"), provider.getDataTypeService(), monitor));
		post("/set_local_variable_type", (q, p) -> service.setLocalVariableType(p, q.required("function_address"), q.required("variable_name"), q.required("new_type"), monitor));
		post("/create_function", (q, p) -> service.createFunction(p, q.required("address"), q.optional("name"), q.bool("disassemble", true), q.optional("mode"), monitor));

		get("/comments", (q, p) -> code.getComments(p, q.required("address")));
		get("/symbols", (q, p) -> code.listSymbols(p, q.optional("namespace"), q.optional("filter"), q.offset(), q.limit(100)));
		get("/call_graph", (q, p) -> code.getCallGraph(p, q.required("address"), q.optional("direction"), q.intParam("depth", 2), q.intParam("max_nodes", 200)));
		get("/function_variables", (q, p) -> code.getFunctionVariables(p, q.required("address"), monitor));
		get("/jump_tables", (q, p) -> code.listJumpTables(p, q.required("address"), monitor));

		post("/disassemble_at", (q, p) -> code.disassembleAt(p, q.required("address"), q.optional("mode"), q.optionalInt("length"), monitor));
		post("/set_register_value", (q, p) -> code.setRegisterValue(p, q.required("register"), q.required("start"), q.required("end"), q.required("value")));
		post("/set_comment", (q, p) -> code.setComment(p, q.required("address"), q.required("type"), q.present("text")));
		post("/create_label", (q, p) -> code.createLabel(p, q.required("address"), q.required("name"), q.optional("namespace")));
		post("/delete_label", (q, p) -> code.deleteLabel(p, q.required("address"), q.required("name")));
		post("/set_function_attributes", (q, p) -> code.setFunctionAttributes(p, q.required("address"), q.optionalBool("no_return"), q.optionalBool("inline"), q.optional("calling_convention"), q.json("tags_add", STRING_LIST), q.json("tags_remove", STRING_LIST)));
		post("/add_reference", (q, p) -> code.addReference(p, q.required("from_address"), q.required("to_address"), q.required("ref_type"), q.intParam("operand_index", 0)));
		post("/remove_reference", (q, p) -> code.removeReference(p, q.required("from_address"), q.required("to_address"), q.intParam("operand_index", 0)));

		post("/emulate_function", (q, p) -> emulation.emulateFunction(p, EmulationRequest.params(q)));

		get("/data_types", (q, p) -> dataTypes.listDataTypes(p, q.optional("filter"), q.optional("category"), q.optional("kind"), q.offset(), q.limit(100)));
		get("/data_type", (q, p) -> dataTypes.getDataType(p, q.required("name")));
		get("/data_type_categories", (q, p) -> dataTypes.listCategories(p, q.offset(), q.limit(200)));

		post("/define_c_types", (q, p) -> dataTypes.defineCTypes(p, q.required("source"), q.optional("category"), q.optional("on_conflict")));
		post("/create_struct", (q, p) -> dataTypes.createStruct(p, q.required("name"), q.optional("category"), q.json("fields", FIELD_LIST), q.optionalInt("size"), q.bool("packing_enabled", false), q.optional("description"), q.optional("on_conflict")));
		post("/create_union", (q, p) -> dataTypes.createUnion(p, q.required("name"), q.optional("category"), q.json("fields", FIELD_LIST), q.optional("description"), q.optional("on_conflict")));
		post("/create_enum", (q, p) -> dataTypes.createEnum(p, q.required("name"), q.optional("category"), q.json("values", ENUM_VALUES), q.intParam("size", 4), q.optional("description"), q.optional("on_conflict")));
		post("/create_typedef", (q, p) -> dataTypes.createTypedef(p, q.required("name"), q.required("base_type"), q.optional("category"), q.optional("on_conflict")));
		post("/create_function_definition", (q, p) -> dataTypes.createFunctionDefinition(p, q.required("prototype"), q.optional("category"), q.optional("on_conflict"), provider.getDataTypeService()));

		post("/add_struct_field", (q, p) -> dataTypes.addCompositeField(p, q.required("name"), q.json("field", FieldSpec.class)));
		post("/update_struct_field", (q, p) -> dataTypes.updateCompositeField(p, q.required("name"), q.optionalInt("offset"), q.optional("field_name"), q.optional("new_name"), q.optional("new_type"), q.optional("comment")));
		post("/delete_struct_field", (q, p) -> dataTypes.deleteCompositeField(p, q.required("name"), q.optionalInt("offset"), q.optional("field_name")));
		post("/set_enum_value", (q, p) -> dataTypes.setEnumValue(p, q.required("name"), q.required("value_name"), q.requiredLong("value"), q.optional("comment")));
		post("/delete_enum_value", (q, p) -> dataTypes.deleteEnumValue(p, q.required("name"), q.required("value_name")));
		post("/rename_data_type", (q, p) -> dataTypes.renameDataType(p, q.required("name"), q.required("new_name")));
		post("/delete_data_type", (q, p) -> dataTypes.deleteDataType(p, q.required("name")));
		post("/apply_data_type", (q, p) -> dataTypes.applyDataType(p, q.required("address"), q.required("type"), q.bool("clear_existing", false)));
	}

	/** The second batch of reverse-engineering tools: undo, memory map, search, p-code, assembler. */
	private void registerRoutesBatch2() {
		TaskMonitor monitor = TaskMonitor.DUMMY;

		get("/undo_status", (q, p) -> undo.status(p));
		post("/undo", (q, p) -> undo.undo(p, q.intParam("count", 1), q.optional("expected")));
		post("/redo", (q, p) -> undo.redo(p, q.intParam("count", 1), q.optional("expected")));

		post("/create_memory_block", (q, p) -> memoryMap.createMemoryBlock(p, q.required("name"), q.required("start"), q.required("size"), q.required("permissions"), q.bool("initialized", true), q.optional("fill_byte"), q.bool("volatile", false)));
		post("/set_block_permissions", (q, p) -> memoryMap.setBlockPermissions(p, q.required("name"), q.optional("permissions"), q.optionalBool("volatile")));
		post("/set_image_base", (q, p) -> memoryMap.setImageBase(p, q.required("address")));
		get("/relocations", (q, p) -> memoryMap.listRelocations(p, q.offset(), q.limit(100)));
		get("/entry_points", (q, p) -> memoryMap.listEntryPoints(p, q.offset(), q.limit(100)));

		get("/search_instructions", (q, p) -> instructions.searchInstructions(p, q.optional("mnemonic"), q.optional("operand_regex"), q.optional("scalar"), q.optional("start"), q.optional("end"), q.offset(), q.limit(100)));
		get("/pcode", (q, p) -> instructions.getPcode(p, q.required("address"), q.optional("level"), monitor));

		get("/bookmarks", (q, p) -> annotations.listBookmarks(p, q.optional("type"), q.optional("category"), q.offset(), q.limit(100)));
		post("/set_bookmark", (q, p) -> annotations.setBookmark(p, q.required("address"), q.required("type"), q.optional("category"), q.present("comment")));
		post("/delete_bookmark", (q, p) -> annotations.deleteBookmark(p, q.required("address"), q.required("type"), q.optional("category")));
		get("/equates", (q, p) -> annotations.listEquates(p, q.optional("address"), q.offset(), q.limit(100)));
		post("/set_equate", (q, p) -> annotations.setEquate(p, q.required("address"), q.intParam("operand_index", 0), q.required("name"), q.required("value")));
		post("/clear_equate", (q, p) -> annotations.clearEquate(p, q.required("address"), q.intParam("operand_index", 0), q.optional("name")));

		post("/assemble_at", (q, p) -> assembler.assembleAt(p, q.required("address"), q.required("instruction"), q.bool("dry_run", true), q.optional("expected"), q.optional("mode"), monitor));
		post("/reanalyze", (q, p) -> analysis.reanalyze(p, q.optional("start"), q.optional("end"), q.intParam("timeout_seconds", AnalysisOperations.DEFAULT_TIMEOUT_SECONDS), "gui".equals(provider.mode())));
	}

	private void get(String path, Handler handler) {
		routes.put(path, new Route("GET", true, handler));
	}

	private void post(String path, Handler handler) {
		routes.put(path, new Route("POST", true, handler));
	}

	private Address currentAddress() {
		return provider.getCurrentAddress();
	}

	private Map<String, Object> health(Program program) {
		Map<String, Object> health = new LinkedHashMap<>();
		health.put("status", "ok");
		health.put("version", VERSION);
		health.put("ghidra_version", Application.getApplicationVersion());
		health.put("mode", provider.mode());
		health.put("capabilities", new TreeSet<>(provider.capabilities()));
		if (program != null) {
			Map<String, Object> info = new LinkedHashMap<>();
			info.put("name", program.getName());
			info.put("project_path",
				program.getDomainFile() != null ? program.getDomainFile().getPathname() : null);
			info.put("language_id", program.getLanguageID().toString());
			health.put("program", info);
		}
		else {
			health.put("program", null);
		}
		return health;
	}

	private void dispatch(HttpExchange exchange) throws IOException {
		try {
			// Browsers attach an Origin header and DNS-rebound requests carry a foreign Host.
			if (exchange.getRequestHeaders().containsKey("Origin") || !hostAllowed(exchange)) {
				throw new McpException("FORBIDDEN", 403, "Cross-origin requests are not allowed");
			}
			String path = exchange.getRequestURI().getPath();
			if (path.length() > 1 && path.endsWith("/")) {
				path = path.substring(0, path.length() - 1);
			}
			Route route = routes.get(path);
			if (route == null) {
				throw new McpException("UNKNOWN_ENDPOINT", 404, "Unknown endpoint: " + path);
			}
			if (!route.method().equalsIgnoreCase(exchange.getRequestMethod())) {
				throw new McpException("METHOD_NOT_ALLOWED", 405,
					path + " requires " + route.method());
			}
			Request request = Request.parse(exchange);
			Program program = provider.getProgram();
			if (route.needsProgram() && program == null) {
				throw McpException.noProgram();
			}
			send(exchange, 200, Json.success(route.handler().handle(request, program)));
		}
		catch (McpException e) {
			send(exchange, e.status(), Json.error(e.code(), e.getMessage()));
		}
		catch (Throwable t) {
			Msg.error(this, "GhidraMCP request failed", t);
			String message = t.getMessage() != null ? t.getMessage() : t.getClass().getName();
			send(exchange, 500, Json.error("INTERNAL_ERROR", message));
		}
	}

	private static boolean hostAllowed(HttpExchange exchange) {
		String host = exchange.getRequestHeaders().getFirst("Host");
		if (host == null) {
			return true;
		}
		int colon = host.lastIndexOf(':');
		if (colon > 0 && host.indexOf(']') < colon) {
			host = host.substring(0, colon);
		}
		return ALLOWED_HOSTS.contains(host.toLowerCase());
	}

	private static void send(HttpExchange exchange, int status, String json) throws IOException {
		byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
		exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
		exchange.sendResponseHeaders(status, bytes.length);
		try (OutputStream os = exchange.getResponseBody()) {
			os.write(bytes);
		}
	}
}
