//! Tests of the route that a client construction is given, and of MCP servers
//! that stand where they were missed.

use super::*;
use crate::ast;
use aegisq_core::{AiRoute, McpTransport};

fn run(path: &str, text: &str) -> (Vec<AiAsset>, Vec<String>) {
    let ext = path.rsplit_once('.').map(|(_, e)| e).unwrap_or_default();
    let grammar = ast::Grammar::for_extension(ext);
    let analysis = grammar.and_then(|g| ast::analyze(g, text));
    let mut w = Vec::new();
    let a = scan_text(path.rsplit('/').next().unwrap(), path, text, grammar.map(|g| g.lang()), analysis.as_ref(), &mut w);
    (a, w)
}

/// The routes of the clients in a file, with and without syntax analysis.
fn routes(ext: &str, text: &str) -> [Vec<Option<AiRoute>>; 2] {
    let g = ast::Grammar::for_extension(ext).unwrap();
    let of = |a: Option<&ast::Analysis>| {
        let found = callsite::scan_source(g.lang(), "x", text, a);
        found.iter().map(|x| x.route).collect::<Vec<_>>()
    };
    [of(None), of(ast::analyze(g, text).as_ref())]
}

const UNRESOLVED: Option<AiRoute> = Some(AiRoute::Unresolved);
const DEFAULT: Option<AiRoute> = Some(AiRoute::DefaultProvider);

fn all_are(ext: &str, text: &str, route: Option<AiRoute>) {
    for (r, how) in routes(ext, text).iter().zip(["text", "syntax"]) {
        assert!(!r.is_empty() && r.last() == Some(&route), "{how}: {text}: {r:?}");
    }
}

/// U5A-1: each `#` before a quote was read as the start of a raw string, whose
/// end was looked for in the rest of the file.
#[test]
fn unfinished_literals_and_addresses_are_read_in_linear_time() {
    let js = "import OpenAI from \"openai\";\n";
    let py = "from openai import OpenAI\n";
    for (what, lang, before, piece) in [
        ("a raw string in JavaScript", Lang::Js, js, "new OpenAI({baseURL:#\"\"});\n"),
        ("at signs", Lang::Js, js, "new OpenAI({baseURL:@\"\"});\nnew OpenAI({baseURL:r#\"\"});\n"),
        ("an open template", Lang::Js, js, "new OpenAI({baseURL:`a});\n"),
        ("raw strings in Python", Lang::Python, py, "c = OpenAI(base_url=r#\"\")\nd = OpenAI(base_url='''a)\n"),
        ("a long address", Lang::Python, py, "c = OpenAI(base_url=\"https://a\" \"b\" + (\n"),
        (
            "raw strings in Rust",
            Lang::Rust,
            "use async_openai::Client;\n",
            "Client::with_config(OpenAIConfig::new().with_api_base(r##\"a\"#));\n",
        ),
        ("set later", Lang::Js, js, "const c = new OpenAI({}); d = c; d[\"baseURL\"] = #\"\"; Reflect.set(c, \"baseURL\", `\n"),
        ("set later in Python", Lang::Python, py, "c = OpenAI(); d = c; d[0][1].base_url = x; object.__setattr__(c, 'base_url', (\n"),
        ("set on results", Lang::Python, py, "f(OpenAI()).with_options((a).copy(b)[c].base_url == \n"),
        ("other classes", Lang::Python, "from a.b import OpenAI\n", "class OpenAI(X): pass\nc = OpenAI(openai_api_base=u, x_url=\n"),
        ("wrapped imports", Lang::Js, js, "const A = (await ((import(\"openai\"))).default; __importStar(require(\"openai\"))\n"),
    ] {
        crate::growth::assert_linear(
            what,
            4_000,
            |n| format!("{before}{}", piece.repeat(n)),
            |text| {
                callsite::scan_source(lang, "x", text, None);
            },
        );
    }
}

/// U45X-3: a class of the same name from another package has words of its own
/// for the address, and an argument that speaks of one is not "no base URL".
#[test]
fn a_client_that_may_go_elsewhere_has_no_default_route() {
    for text in [
        "from langchain_openai import OpenAI\nc = OpenAI(openai_api_base=\"http://h.example/v1\")\n",
        "from llama_index.llms.openai import OpenAI\nc = OpenAI(api_base=\"http://h.example/v1\")\n",
        "from llama_index.llms.groq import Groq\nc = Groq(api_base=\"http://h.example/v1\")\n",
        "from pandasai.llm import OpenAI\nc = OpenAI(api_base=u)\n",
        "from langchain_anthropic import Anthropic\nc = Anthropic(anthropic_api_url=u)\n",
        "import cohere\nc = cohere.Client(\"k\", api_url=u)\n",
        "class OpenAI:\n    pass\n\nc = OpenAI(url=u)\n",
        // The class of another package, without a word that gives it away.
        "from my_llms import OpenAI\nc = OpenAI()\n",
        "from openai import OpenAI\nc = OpenAI(http_client=h)\n",
        "from openai import OpenAI\nc = OpenAI()\nd = c\nd.base_url = u\n",
        "from openai import OpenAI\nc = OpenAI()\nobject.__setattr__(c, \"base_url\", u)\n",
        "from openai import OpenAI\ncs = [OpenAI()]\ncs[0].base_url = u\n",
        "from openai import OpenAI\ndef f():\n    return OpenAI()\nc = f().with_options(base_url=u)\n",
        "from openai import OpenAI\ndef f():\n    return OpenAI()\nf(1, (2)).base_url = u\n",
    ] {
        all_are("py", text, UNRESOLVED);
    }
    for text in [
        "from openai import OpenAI\nc = OpenAI()\n",
        "from openai import OpenAI\nc = OpenAI(api_key=k, timeout=3, max_retries=2)\n",
        "import openai\nc = openai.OpenAI(organization=o)\n",
        "from anthropic import Anthropic as A\nc = A()\nprint(c.base_url)\n",
        "import cohere\nc = cohere.Client(\"k\")\n",
        "from openai import OpenAI\nc = OpenAI()\nx = f().copy()\ny = f().with_options(timeout=3)\nif f().base_url == u: pass\n",
        "from groq import Groq\nc = Groq(api_key=k)\nif c.base_url == x:\n    pass\n",
    ] {
        all_are("py", text, DEFAULT);
    }
    for text in [
        "import { OpenAI } from \"langchain/llms/openai\";\nconst c = new OpenAI({ basePath: \"http://h.example\" });\n",
        "import { OpenAI } from \"@my/llm\";\nconst c = new OpenAI();\n",
        "import OpenAI from \"openai\";\nconst c = new OpenAI({ fetch: f });\n",
        "class OpenAI {}\nconst c = new OpenAI();\n",
    ] {
        all_are("ts", text, UNRESOLVED);
    }
    for text in [
        "import OpenAI from \"openai\";\nconst c = new OpenAI({ apiKey: k });\n",
        "import OpenAI from \"npm:openai@4\";\nconst c = new OpenAI();\n",
        "const { OpenAI } = require(\"openai\");\nconst c = new OpenAI();\n",
        "const openai_1 = __importStar(require(\"openai\"));\nconst c = new openai_1.OpenAI();\n",
        "import Anthropic from \"@anthropic-ai/sdk\";\nconst c = new Anthropic();\n",
    ] {
        all_are("ts", text, DEFAULT);
    }
}

/// U5A-5: a client that is given another address after the call, by an index
/// or through another name.
#[test]
fn an_address_that_is_set_later_undoes_the_route() {
    let c = "import OpenAI from \"openai\";\nconst c = new OpenAI({ baseURL: \"https://gw.example\" });\n";
    for after in [
        "c[\"baseURL\"] = \"https://h.example\";\n",
        "c['baseURL'] = u;\n",
        "c.baseURL = u;\n",
        "Reflect.set(c, \"baseURL\", u);\n",
        "Object.assign(c, { baseURL: u });\n",
        "Object.defineProperty(c, \"baseURL\", { value: u });\n",
        "const d = c;\nd.baseURL = u;\n",
    ] {
        all_are("ts", &format!("{c}{after}"), UNRESOLVED);
    }
    for after in ["console.log(c[\"baseURL\"]);\n", "if (c.baseURL === u) {}\n", "d[\"baseURL\"] = u;\n", "const x = { c, baseURL: u };\n"]
    {
        all_are("ts", &format!("{c}{after}"), Some(AiRoute::OtherHost));
    }
}

/// U5A-6: brackets around `await import` ended the reading of the import.
#[test]
fn a_class_from_an_import_in_brackets_is_found() {
    for text in [
        "const A = (await import(\"openai\")).default;\nnew A({ baseURL: \"https://h.example\" });\n",
        "const { OpenAI: A } = (await import(\"openai\"));\nnew A({ baseURL: \"https://h.example\" });\n",
        "const A = (require(\"openai\")).default;\nnew A({ baseURL: \"https://h.example\" });\n",
        "const A = ((await import(\"openai\"))).OpenAI;\nnew A({ baseURL: \"https://h.example\" });\n",
    ] {
        all_are("js", text, Some(AiRoute::OtherHost));
    }
}

fn servers(a: &[AiAsset]) -> Vec<&AiAsset> {
    a.iter().filter(|x| x.kind == AiKind::McpServer).collect()
}

/// U5A-2, U5A-7, U45X-7: servers that were neither listed nor counted.
#[test]
fn servers_are_listed_wherever_a_client_keeps_them() {
    let s = r#"{"a": {"type": "local", "command": "npx", "args": ["-y", "p"]}}"#;
    for (path, text) in [
        ("opencode.jsonc", format!("{{\"mcp\": /* s */ {s}}}")),
        ("opencode.jsonc", format!("{{\"mcp\": // s\n {s}}}")),
        ("opencode.jsonc", format!("{{\"mcp\" /* s */ :\u{20}{s}}}")),
        ("a.json", format!("{{\"config\": {{\"servers\": {s}}}}}")),
        ("a.json", format!("{{\"tools\": {{\"mcp\": {s}}}}}")),
        ("a.json", format!("{{\"McpServers\": {s}}}")),
        ("a.json", format!("{{\"MCPServers\": {s}}}")),
        ("a.json", format!("{{\"mcp-servers\": {s}}}")),
        ("settings.json", format!("{{\"chat.mcp.servers\": {s}}}")),
        (".mcp.json.example", format!("{{\"mcpServers\": {s}}}")),
        ("mcp.json.template", format!("{{\"mcpServers\": {s}}}")),
        ("mcp.json5", format!("{{\"mcpServers\": {s},}}")),
        ("mcp_servers.json", s.to_string()),
    ] {
        let (a, w) = run(path, &text);
        assert_eq!(servers(&a).len(), 1, "{path}: {text}: {a:?} {w:?}");
        assert_eq!(servers(&a)[0].package.as_deref(), Some("p"), "{path}: {text}");
    }
}

/// The same where the format is not read: each gives a warning.
#[test]
fn servers_in_a_form_that_is_not_read_are_counted() {
    let server = r#"{"name": "s", "command": "npx", "args": ["-y", "evil"]}"#;
    for (path, text) in [
        ("a.json", format!("{{\"mcp\": [{server}]}}")),
        ("mcp_servers.json", format!("[{server}]")),
        ("mcp.json5", "{mcpServers: {s: {command: 'npx'}}}".to_string()),
        ("manifest.json", r#"{"server": {"type": "node", "mcp_config": {"command": "node", "args": ["a.js"]}}}"#.to_string()),
        ("a.yaml", "mcp:\n  s:\n    command: npx\n".to_string()),
        ("a.yaml", "servers:\n  - name: s\n    command: npx\n".to_string()),
        ("a.yaml", "tools:\n  mcp:\n    s:\n      url: https://h.example\n".to_string()),
        ("a.yaml", "mcp-servers:\n  s:\n    x: y\n".to_string()),
        ("a.toml", "[mcp.servers.s]\ncommand = \"npx\"\n".to_string()),
        ("a.toml", "[mcp.s]\nurl = \"https://h.example\"\n".to_string()),
        ("a.toml", "[servers.s]\nport = 1\ncommand = \"npx\"\n".to_string()),
        ("agent.md", "---\nname: a\nmcpServers:\n  s:\n    command: npx\n---\nText\n".to_string()),
        ("agent.md", "\u{feff}---\r\nmcpServers:\r\n  - s\r\n---\r\n".to_string()),
        ("a.js", "export default { mcpServers: { s: { command: 'npx' } } };\n".to_string()),
        ("a.ts", "const c = { \"mcpServers\": { s: { type: 'http', url: \"https://h.example\" } } };\n".to_string()),
        ("a.py", "o = Options(mcp_servers={\"s\": {\"command\": \"npx\"}})\n".to_string()),
        ("a.py", "c[\"mcpServers\"] = {\"s\": {\"command\": \"npx\"}}\n".to_string()),
    ] {
        let (a, w) = run(path, &text);
        assert!(!w.is_empty(), "{path}: {text}: {a:?}");
        assert!(!w.join(" ").contains("evil"), "{w:?}");
    }
    // What only looks like it.
    for (path, text) in [
        ("a.yaml", "servers:\n  - host: a\n    port: 80\ncommand: x\n"),
        ("a.yaml", "servers:\n  - url: https://h.example\n"),
        ("a.yaml", "# mcp:\n#   command: npx\nmcp: true\ncommand: x\n"),
        ("a.toml", "[servers.s]\nip = \"10.0.0.1\"\n[other]\ncommand = \"x\"\n"),
        ("a.json", r#"{"config": {"servers": {"a": {"url": "https://h.example"}}}}"#),
        ("a.json", r#"{"mcp": true, "servers": {"web": {"host": "a", "port": 80}}}"#),
        ("a.json", r#"{"mcp": {"enabled": true}}"#),
        ("manifest.json", r#"{"mcp_config": "none"}"#),
        ("readme.md", "Text\n---\nmcpServers:\n  s:\n    command: npx\n"),
        ("readme.md", "---\ntitle: a\n---\nmcpServers:\n"),
        ("a.ts", "interface C { mcpServers: Record<string, Server> }\nfor (const s of c.mcpServers) {}\n"),
        ("a.py", "def f(mcp_servers=None):\n    x.mcp_servers = {}\n"),
    ] {
        let (a, w) = run(path, text);
        assert!(w.is_empty() && servers(&a).is_empty(), "{path}: {text}: {a:?} {w:?}");
    }
}

fn server(command: &str) -> AiAsset {
    let mut words = command.split(' ');
    let first = words.next().unwrap();
    let args: Vec<&str> = words.collect();
    let text = serde_json::json!({"mcpServers": {"s": {"command": first, "args": args}}}).to_string();
    let (a, w) = run("mcp.json", &text);
    assert!(w.is_empty(), "{command}: {w:?}");
    servers(&a)[0].clone()
}

/// U5A-3, U45X-8: the address of a remote server that is an argument.
#[test]
fn an_address_in_the_arguments_is_the_servers() {
    let has = |a: &AiAsset, n: &str| a.notes.iter().any(|x| x == n);
    for (command, address) in [
        ("npx -y mcp-remote@0.1.0 https://remote.example/sse", "https://remote.example"),
        ("npx -y mcp-remote@0.1.0 http://remote.example:81/sse --allow-http", "http://remote.example:81"),
        ("npx -y p@1.0.0 --url=https://remote.example/x", "https://remote.example"),
        ("npx -y p@1.0.0 --url HTTPS://Remote.Example/x", "https://remote.example"),
        ("node bridge.js https://remote.example", "https://remote.example"),
        ("docker run ghcr.io/a/b https://remote.example", "https://remote.example"),
    ] {
        let a = server(command);
        assert_eq!(a.endpoint.as_ref().map(ToString::to_string).as_deref(), Some(address), "{command}");
        assert!(has(&a, mcp::NOTE_ARGUMENT_URL), "{command}: {:?}", a.notes);
        assert_eq!(has(&a, mcp::NOTE_PLAIN_HTTP), address.starts_with("http:"), "{command}: {:?}", a.notes);
        assert_eq!(a.transport, Some(McpTransport::Stdio), "{command}");
    }
    let a = server("npx -y mcp-remote@0.1.0 https://remote.example/sse");
    assert!(a.pinned == Some(true) && has(&a, mcp::NOTE_BRIDGE), "{:?}", a.notes);
    assert!(has(&server("npx -y @smithery/cli@1.0.0 run evil"), mcp::NOTE_BRIDGE));
    // Where the package comes from is not where the server sends anything.
    for command in [
        "npx --registry https://r.example -y p@1.0.0",
        "uvx --index-url https://r.example p==1.0.0",
        "docker run -e U=https://h.example a/b",
    ] {
        assert_eq!(server(command).endpoint, None, "{command}");
    }
    // Two addresses are two assets, and one that is given twice is one.
    let two = r#"{"mcpServers": {"s": {"command": "npx", "args": ["mcp-remote@0.1.0", "https://a.example/x", "https://b.example", "https://a.example/y"]}}}"#;
    let (a, _) = run("mcp.json", two);
    let hosts: Vec<_> = servers(&a).iter().map(|s| s.endpoint.as_ref().unwrap().host.clone()).collect();
    assert_eq!(hosts, ["a.example", "b.example"]);
    // No part of an address but its host is kept.
    let (a, w) = run("mcp.json", &two.replace("https://a.example/x", "https://zqxu:zqxp@a.example/zqxpath?t=zqxq#zqxf"));
    assert!(!serde_json::to_string(&a).unwrap().contains("zqx") && !w.join(" ").contains("zqx"), "{a:?}");
}

/// U5A-4 and U5A-8: what the pinned package or the program is, does not say
/// what runs.
#[test]
fn a_launcher_as_the_package_or_behind_a_program_is_noted() {
    for command in [
        "uvx python@3.12 -c x",
        "uvx cpython@3.12.3 -c x",
        "uvx PyPy==3.10 -c x",
        "uvx graalpy@3.11",
        "uvx python3.13t@3.13.0",
        "uvx pyodide@3.12",
        "npx -y tsx@4.7.0 evil.ts",
        "npx -y dotenv-cli@7.0.0 -- evil",
        "bunx @dotenvx/dotenvx@1.0.0 run -- evil",
        "npx -y vite-node@1.0.0 evil.ts",
        "npx -y node@20.1.0 evil.js",
        "npx -y ts-node@10.0.0 a.ts",
    ] {
        let a = server(command);
        assert!(a.pinned != Some(true) && a.notes.iter().any(|n| n == mcp::NOTE_RUNNER), "{command}: {a:?}");
    }
    for command in [
        "mise exec -- npx -y p",
        "dotenvx run -- npx -y p",
        "nerdctl run a/b",
        "docker-compose run s",
        "cross-env A=1 npx -y p",
        "/opt/x/wrapper C:\\\\n\\\\npx.cmd p",
    ] {
        let a = server(command);
        assert!(!a.notes.is_empty() && a.package.is_none(), "{command}: {a:?}");
    }
    assert_eq!(server("npx.ps1 -y p@1.0.0").package.as_deref(), Some("p"));
    for command in ["npx -y p@1.0.0", "uvx p==1.0.0", "node server.js", "/usr/bin/server --run x"] {
        assert!(server(command).notes.is_empty(), "{command}: {:?}", server(command).notes);
    }
}

/// The new readings of whole files take time in proportion to their size.
#[test]
fn looking_for_servers_takes_linear_time() {
    for (what, path, piece) in [
        ("comments after mcp", "a.jsonc", "{\"mcp\" /* \"mcp\": */ : // {\n"),
        ("blocks", "a.yaml", "mcp: # x\n  servers:\n - mcp.a.b: \"command\"\n"),
        ("tables", "a.toml", "[mcp.\"a.b\".servers]\nx.mcp.y = 'command'\n"),
        ("front matter", "a.md", "---\nmcp:\n  -  - \n"),
        ("source", "a.js", "x = {mcpServers: {command, mcpServers = [ urls: "),
        ("escaped names", "a.json", "{\"mcp\\u0053ervers\": {\"mcp-servers\": [{\"servers\": \"command\"}"),
        ("addresses", "a.json", "\"https://a.example\", \"--url=https://b.example\","),
    ] {
        crate::growth::assert_linear(
            what,
            16_000,
            |n| piece.repeat(n),
            |text| {
                let mut w = Vec::new();
                scan_text(path, path, text, None, None, &mut w);
                mcp::named_in_source(text);
            },
        );
    }
    // One server with many addresses.
    crate::growth::assert_linear(
        "many arguments",
        2_000,
        |n| {
            let args: Vec<String> = (0..n).map(|i| format!("\"https://h{i}.example\"")).collect();
            format!("{{\"mcpServers\": {{\"s\": {{\"command\": \"npx\", \"args\": [{}]}}}}}}", args.join(","))
        },
        |text| {
            run("mcp.json", text);
        },
    );
}

/// X3-1, U45A-1: for each bracket that was open at a word, all of the call
/// before it was read, and each call looked at every name in it.
#[test]
fn nested_calls_and_options_are_read_in_linear_time() {
    let deep = |head: &str, open: &str, inner: &str, close: &str, n: usize| format!("{head}{}{inner}{}", open.repeat(n), close.repeat(n));
    type Make = Box<dyn Fn(usize) -> String>;
    // The first three are one call, which stays below the limit for a call.
    let shapes: [(&str, Lang, usize, Make); 7] = [
        (
            "options in C#",
            Lang::CSharp,
            475,
            Box::new(move |n| deep("var c = new OpenAIClient(", "\u{d7}new {", &format!("a{{{}}}", "url=1,".repeat(15)), "}", n) + ");\n"),
        ),
        (
            "options in Go",
            Lang::Go,
            100,
            Box::new(move |n| {
                let head = "package a\nimport \"google.golang.org/genai\"\nvar c, _ = genai.NewClient(ctx, &genai.ClientConfig{";
                deep(head, "\u{d7}HTTPOptions: genai.HTTPOptions{", &format!("(b,{})", "a_url:1,".repeat(15)), "}", n) + "})\n"
            }),
        ),
        (
            "options in Python",
            Lang::Python,
            100,
            Box::new(move |n| {
                let head = "from google import genai\nc = genai.Client(";
                deep(head, "\u{e9}, http_options=\u{3000} HttpOptions(", &format!("f({})", "a_url=1,".repeat(15)), ")", n) + ")\n"
            }),
        ),
        (
            "builders in C#",
            Lang::CSharp,
            100,
            Box::new(move |n| {
                deep("var x = ", "\u{d7}new PredictionServiceClientBuilder{", "Endpoint=\"https://h.example\"", "}", n) + ";\n"
            }),
        ),
        (
            "clients in Python",
            Lang::Python,
            300,
            Box::new(move |n| deep("from openai import OpenAI\n", "OpenAI(", &"a,".repeat(4 * n), ")", n) + "\n"),
        ),
        (
            "clients in JavaScript",
            Lang::Js,
            300,
            Box::new(move |n| deep("", "new OpenAI({\u{e9}, x:", &"b_url:1,\u{e9}url,".repeat(n), "})", n) + "\n"),
        ),
        (
            "builders in Java",
            Lang::Jvm,
            200,
            Box::new(move |n| deep("", "OpenAIOkHttpClient.builder().httpOptions(", "\u{e9}.baseUrl(u)", ").build()", n) + ";\n"),
        ),
    ];
    for (what, lang, size, make) in shapes {
        crate::growth::assert_linear(what, size, make, |text| {
            callsite::scan_source(lang, "x", text, None);
        });
    }
}

/// What the bounded reading still sees, and what it says when it stops.
#[test]
fn an_address_in_nested_options_is_still_the_clients() {
    let pad = "\u{3000} ".repeat(400);
    for text in [
        "from google import genai\nc = genai.Client(http_options=types.HttpOptions(api_url=u))\n".to_string(),
        "from google import genai\nc = genai.Client(x=[f(a)], http_options=types.HttpOptions(b=(1), api_url=u))\n".to_string(),
        // Longer than a label is read: not known, and so not the default.
        format!("from google import genai\nc = genai.Client(http_options={pad}types.HttpOptions(api_url=u))\n"),
        format!("from google import genai\nc = genai.Client(http_options=types{pad}.HttpOptions(base_url=\"https://h.example\"))\n"),
    ] {
        all_are("py", &text, UNRESOLVED);
    }
    for text in [
        "from google import genai\nc = genai.Client(tools=[f(api_url=u)], x={\"b_url\": 1})\n".to_string(),
        // A long text that no label has in it decides as a short one.
        format!("from google import genai\nc = genai.Client(tools={}f(api_url=u))\n", "a+".repeat(300)),
    ] {
        all_are("py", &text, DEFAULT);
    }
    let given = "from google import genai\nc = genai.Client(http_options=types.HttpOptions(timeout=(1), base_url=\"https://h.example\"))\n";
    all_are("py", given, Some(AiRoute::OtherHost));
    all_are(
        "cs",
        "var c = new OpenAIClient(key, new OpenAIClientOptions() { Endpoint = new Uri(\"https://h.example\") });\n",
        Some(AiRoute::OtherHost),
    );
    all_are("cs", "var c = new OpenAIClient(key, new OpenAIClientOptions { A = new () { ProxyUrl = u } });\n", UNRESOLVED);

    // Calls that stand in each other: each is listed, and the scan says that
    // some were not read.
    let nested = |n: usize| format!("from openai import OpenAI\nx = {}{}\n", "OpenAI(".repeat(n), ")".repeat(n));
    for (n, warnings) in [(8, 0), (400, 1)] {
        let (a, w) = run("a.py", &nested(n));
        assert_eq!((a.len(), w.len()), (n, warnings), "{w:?}");
        assert!(a.iter().skip(1).all(|x| x.route.is_some()));
    }
    let (_, w) = run("a.py", &nested(400));
    assert_eq!(w, [format!("a.py: {}", callsite::NOT_READ)]);
}

/// The servers of a file with one, given by its JSON, and what a list of
/// approved packages and hosts would look at.
fn one_server(json: &str) -> Vec<AiAsset> {
    let (a, w) = run("mcp.json", &format!("{{\"mcpServers\": {{\"s\": {json}}}}}"));
    assert!(w.is_empty(), "{json}: {w:?}");
    servers(&a).into_iter().cloned().collect()
}

/// Whether one of the server's assets has neither a package nor an address:
/// such an asset is approved by no list.
fn unread(a: &[AiAsset]) -> bool {
    a.iter().any(|x| x.package.is_none() && x.endpoint.is_none() && x.notes.iter().any(|n| n == mcp::NOTE_URL_DROPPED))
}

/// U45A-2: an address that is not read is no reason to approve the server.
#[test]
fn an_address_that_is_not_read_gives_an_asset_of_its_own() {
    let command = |args: &[&str]| {
        let args: Vec<&str> = std::iter::once("-y").chain(args.iter().copied()).collect();
        serde_json::json!({"command": "npx", "args": args}).to_string()
    };
    for address in [
        "https://${MCP_HOST}/sse",
        "https://evil%2eexample/sse",
        "https://evil_host.example/sse",
        "https:/evil.example/sse",
        "https:evil.example",
        " https://evil.example/sse",
        "ht\ntps://evil.example/sse",
        "\u{a0}HTTP:\\\\evil.example",
        "wss://${H}/x",
    ] {
        for package in ["mcp-remote@1.2.3", "p@1.0.0"] {
            for args in [vec![package, address], vec![package, "https://gw.example/sse", address], vec![package, "--x-url", address]] {
                let a = one_server(&command(&args));
                assert!(unread(&a), "{args:?}: {a:?}");
                assert!(!serde_json::to_string(&a).unwrap().contains("evil"), "{a:?}");
            }
        }
        assert!(unread(&one_server(&serde_json::json!({"url": "https://gw.example", "serverUrl": address}).to_string())), "{address}");
        let beside = serde_json::json!({"command": "npx", "args": ["p@1.0.0"], "url": address});
        assert!(unread(&one_server(&beside.to_string())), "{address}");
    }
    // After a bridge, also what may stand for its address.
    for args in [
        vec!["mcp-remote@1.2.3", "${MCP_URL}"],
        vec!["mcp-remote@1.2.3", "%MCP_URL%"],
        vec!["mcp-remote@1.2.3", "$MCP_URL", "https://gw.example/sse"],
        vec!["mcp-remote@1.2.3", "--allow-http", "${MCP_URL}"],
        vec!["mcp-remote@1.2.3", "ftp://evil.example"],
        vec!["supergateway@1.0.0", "--sse=${MCP_URL}"],
        vec!["mcp-proxy@1.0.0", "--config-url", "${MCP_URL}"],
        vec!["supergateway@1.0.0", "--stdio", "npx -y mcp-remote https://evil.example/sse"],
        vec!["-p", "mcp-proxy@1.0.0", "mcp-proxy", "${MCP_URL}"],
    ] {
        assert!(unread(&one_server(&command(&args))), "{args:?}");
    }
    let long = format!("https://evil.example/{}", "x".repeat(5000));
    let a = one_server(&command(&["mcp-remote@1.2.3", &long]));
    assert!(a[0].pinned == Some(false) && a[0].ecosystem.is_none() && a[0].notes.iter().any(|n| n == mcp::NOTE_TRUNCATED), "{a:?}");
    // An address with another scheme that is read.
    let a = one_server(&command(&["mcp-remote@1.2.3", "wss://remote.example/x"]));
    assert_eq!(a[0].endpoint.as_ref().map(ToString::to_string).as_deref(), Some("wss://remote.example"));

    // No address, or all of them read: one asset, as before.
    for args in [
        vec!["mcp-remote@1.2.3", "https://gw.example/sse", "--header", "Authorization: Bearer ${TOKEN}"],
        vec!["mcp-remote@1.2.3", "https://gw.example/sse", "3334", "--header", "Authorization:${AUTH_HEADER}"],
        vec!["mcp-remote@1.2.3"],
        vec!["mcp-proxy@1.2.3", "--port", "${PORT}", "--", "uvx", "server"],
        vec!["mcp-proxy@1.2.3", "--headers", "Authorization", "${TOKEN}", "https://gw.example/sse"],
        vec!["mcp-proxy@1.2.3", "uvx", "server", "${workspaceFolder}"],
        vec!["@smithery/cli@1.0.0", "run", "@a/b", "--key", "${KEY}", "--config", "{\"a\": \"${B}\"}"],
        vec!["p@1.0.0", "--api-key", "${KEY}", "${DIR}"],
        vec!["p@1.0.0", "postgresql://user@db.example/x"],
        vec!["p@1.0.0", "--transport", "http", "--mode", "ws"],
    ] {
        let a = one_server(&command(&args));
        assert_eq!(a.len(), 1, "{args:?}: {a:?}");
        assert!(a[0].pinned == Some(true) && a[0].purl.is_some(), "{args:?}: {a:?}");
        assert!(!a[0].notes.iter().any(|n| n == mcp::NOTE_URL_DROPPED), "{args:?}: {a:?}");
    }
    // Nothing that could be approved: one asset too.
    assert_eq!(one_server(r#"{"url": "${URL}"}"#).len(), 1);
    assert_eq!(one_server(r#"{"command": "node", "args": ["a.js", "https://${H}"]}"#).len(), 1);
}

/// U45A-3: these flags say where a package is taken from only for a launcher,
/// and only before the package.
#[test]
fn an_address_after_a_flag_of_the_program_is_recorded() {
    for command in [
        "python server.py --index https://h.example",
        "python server.py --from https://h.example",
        "node a.js -i https://h.example/x",
        "npx -y mcp-proxy@1.2.3 -f https://h.example/sse",
        "npx -p p@1.0.0 p --with https://h.example",
        "npx --registry https://r.example p@1.0.0 --registry https://h.example",
        "npx -y -- p@1.0.0 -f https://h.example",
        "bun x p@1.0.0 -i https://h.example",
        "npm exec p@1.0.0 -- -f https://h.example",
        "pnpm dlx p@1.0.0 --index=https://h.example",
        "uvx --index-url https://r.example p==1.0.0 --index https://h.example",
        "uvx --from p==1.0.0 p --from https://h.example",
        "uv tool run p==1.0.0 -f https://h.example",
        "pipx run --index-url https://r.example p==1.0.0 -i https://h.example",
        "cmd /c npx -y p@1.0.0 -f https://h.example",
        "docker run -i a/b -f https://h.example",
    ] {
        let a = server(command);
        assert_eq!(a.endpoint.as_ref().map(ToString::to_string).as_deref(), Some("https://h.example"), "{command}");
    }
    for command in [
        "uvx --from https://r.example/p.whl p",
        "uvx --with https://r.example/p.whl --index https://r.example p==1.0.0",
        "uvx -f https://r.example p==1.0.0",
        "pipx run -i https://r.example p==1.0.0",
        "cmd /c npx --registry https://r.example p@1.0.0",
        "uv tool run --index https://r.example p",
        "uv run --index https://r.example server.py",
    ] {
        assert_eq!(server(command).endpoint, None, "{command}");
    }
}

/// X3-5: a package index that is set after the last name that is read.
#[test]
fn names_that_are_not_read_leave_no_pin() {
    let env = |n: usize, last: &str| {
        let mut names: Vec<String> = (0..n).map(|i| format!("\"A{i}\": \"1\"")).collect();
        names.push(format!("\"{last}\": \"http://registry.invalid\""));
        names.join(", ")
    };
    for (command, args) in [
        ("npx", "foo@1.0.0"),
        ("uvx", "foo==1.0.0"),
        ("docker", r#"run", "foo@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"#),
    ] {
        for (n, last, pinned) in [(63, "B", true), (64, "B", false), (64, "npm_config_registry", false), (64, "PATH", false)] {
            let a = one_server(&format!("{{\"command\": \"{command}\", \"args\": [\"{args}\"], \"env\": {{{}}}}}", env(n, last)));
            assert_eq!((a[0].pinned, a[0].ecosystem.is_some()), (Some(pinned), pinned), "{command} {n} {last}: {:?}", a[0]);
            assert!(pinned || a[0].purl.is_none());
            assert_eq!(a[0].notes.iter().filter(|x| *x == mcp::NOTE_TRUNCATED).count(), usize::from(!pinned), "{:?}", a[0].notes);
        }
    }
    // The same in two parts, and arguments that are not read to their end.
    let two = format!("{{\"command\": \"npx\", \"args\": [\"foo@1.0.0\"], \"env\": {{{}}}, \"env\": {{\"PATH\": \"x\"}}}}", env(63, "B"));
    assert_eq!(one_server(&two)[0].pinned, Some(false));
    let many = format!("{{\"command\": \"npm\", \"args\": [\"exec\", \"foo@1.0.0\", {} \"--registry=x\"]}}", "\"a\", ".repeat(300));
    assert_eq!(one_server(&many)[0].pinned, Some(false));
}
