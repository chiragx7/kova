package codegen

import (
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kova/internal/diag"
	"kova/internal/parser"
	"kova/internal/perms"
	"kova/internal/types"
)

func compileAndRun(t *testing.T, src string, envVars []string) (string, int) {
	t.Helper()
	var diags diag.Bag
	prog := parser.Parse("e2e.kova", src, &diags)
	if diags.HasErrors() {
		for _, d := range diags.All() {
			t.Fatalf("parse error:\n%s", d.Format(src))
		}
	}
	info := types.Check(prog, &diags)
	if diags.HasErrors() {
		for _, d := range diags.All() {
			t.Fatalf("type error:\n%s", d.Format(src))
		}
	}
	permRes := perms.Verify(prog, nil, &diags)
	if diags.HasErrors() {
		for _, d := range diags.All() {
			t.Fatalf("security error:\n%s", d.Format(src))
		}
	}

	cSrc, err := GenerateC11(prog, info, permRes)
	if err != nil {
		t.Fatalf("codegen error: %v", err)
	}

	tmpDir := t.TempDir()
	cPath := filepath.Join(tmpDir, "out.c")
	binPath := filepath.Join(tmpDir, "app")
	if err := os.WriteFile(cPath, []byte(cSrc), 0644); err != nil {
		t.Fatalf("write C file: %v", err)
	}

	// Compile with strict warnings + AddressSanitizer + UndefinedBehaviorSanitizer + OpenSSL
	cmd := exec.Command("gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-infinite-recursion", "-fsanitize=address,undefined", "-O1", cPath, "-o", binPath, "-lssl", "-lcrypto")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("gcc failed:\n%s\n--- Generated C ---\n%s", string(out), cSrc)
	}

	runCmd := exec.Command(binPath)
	runCmd.Env = append(os.Environ(), envVars...)
	out, err := runCmd.CombinedOutput()
	exitCode := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
		} else {
			t.Fatalf("failed to execute binary: %v", err)
		}
	}
	return string(out), exitCode
}

func TestE2ENativeExecutionWithSanitizers(t *testing.T) {
	src := `struct Point {
    x: Int,
    y: Int
}

fn add_mut(mut total: Int, delta: Int) {
    total += delta
}

fn maybe_double(x: Int) -> Option<Int> {
    if x > 0 {
        return Some(x * 2)
    }
    return None
}

fn main() needs console {
    let mut sum = 0
    for i in 1..6 {
        add_mut(sum, i)
    }
    console.print_int(sum)

    let p = Point { x: 10, y: 20 }
    console.print_int(p.x + p.y)

    let d = maybe_double(7)
    let res = match d {
        Some(v) => v
        None => 0
    }
    console.print_int(res)
    console.println("hello " + "kova")
}
`
	out, code := compileAndRun(t, src, nil)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d:\n%s", code, out)
	}
	want := "15\n30\n14\nhello kova\n"
	if out != want {
		t.Errorf("got output:\n%q\nwant:\n%q", out, want)
	}
}

func TestE2ERuntimeSecurityGuards(t *testing.T) {
	// Dynamic env key blocked at runtime even though function has env("ALLOWED_KEY")
	src := `fn read_dynamic(key: String) -> Result<String, String>
    needs env("ALLOWED_KEY")
{
    return env.get(key)
}

fn main()
    needs env("ALLOWED_KEY")
    needs console
{
    let ok_res = read_dynamic("ALLOWED_KEY")
    match ok_res {
        Ok(v) => console.println("OK:" + v)
        Err(e) => console.println("ERR:" + e)
    }

    let bad_res = read_dynamic("SECRET_KEY")
    match bad_res {
        Ok(v) => console.println("LEAKED:" + v)
        Err(e) => console.println("BLOCKED:" + e)
    }
}
`
	out, code := compileAndRun(t, src, []string{"ALLOWED_KEY=public_val", "SECRET_KEY=top_secret"})
	if code != 0 {
		t.Fatalf("expected exit 0, got %d:\n%s", code, out)
	}
	if !strings.Contains(out, "OK:public_val") {
		t.Errorf("expected allowed key to succeed, got:\n%s", out)
	}
	if strings.Contains(out, "top_secret") || !strings.Contains(out, "BLOCKED:SECURITY VIOLATION") {
		t.Errorf("expected secret key to be blocked at runtime, got:\n%s", out)
	}
}

func TestE2ERuntimePathTraversalBlocked(t *testing.T) {
	src := `fn try_read(p: String) -> Result<String, String>
    needs fs.read("./safe")
{
    return fs.read(p)
}

fn main()
    needs fs.read("./safe")
    needs console
{
    let r = try_read("./safe/../../etc/passwd")
    match r {
        Ok(v) => console.println("LEAKED")
        Err(e) => console.println("BLOCKED:" + e)
    }
}
`
	out, code := compileAndRun(t, src, nil)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d:\n%s", code, out)
	}
	if !strings.Contains(out, "BLOCKED:SECURITY VIOLATION") {
		t.Errorf("expected runtime path traversal block, got:\n%s", out)
	}
}

func TestE2EIntegerOverflowAndDivByZeroTrapped(t *testing.T) {
	divSrc := `fn main() needs console {
    let a = 10
    let b = 0
    console.print_int(a / b)
}`
	out, code := compileAndRun(t, divSrc, nil)
	if code != 103 || !strings.Contains(out, "division by zero") {
		t.Errorf("expected clean division-by-zero panic (exit 103), got exit=%d out=%q", code, out)
	}

	overflowSrc := `fn main() needs console {
    let a = 9223372036854775807
    let b = 1
    console.print_int(a + b)
}`
	out2, code2 := compileAndRun(t, overflowSrc, nil)
	if code2 != 102 || !strings.Contains(out2, "overflow") {
		t.Errorf("expected clean integer overflow panic (exit 102), got exit=%d out=%q", code2, out2)
	}

	mulOverflowSrc := `fn main() needs console {
    let a = 1000000000000
    let b = 1000000000000
    console.print_int(a * b)
}`
	out3, code3 := compileAndRun(t, mulOverflowSrc, nil)
	if code3 != 102 || !strings.Contains(out3, "overflow") {
		t.Errorf("expected multiplication overflow panic (exit 102), got exit=%d out=%q", code3, out3)
	}

	modZeroSrc := `fn main() needs console {
    let a = 10
    let b = 0
    console.print_int(a % b)
}`
	out4, code4 := compileAndRun(t, modZeroSrc, nil)
	if code4 != 103 || !strings.Contains(out4, "modulo by zero") {
		t.Errorf("expected modulo-by-zero panic (exit 103), got exit=%d out=%q", code4, out4)
	}
}

func TestE2ECKeywordCollisionSafety(t *testing.T) {
	// Variables, parameters, and struct fields named after C11 keywords must compile cleanly with -Werror
	src := `struct Data {
    default: Int,
    switch: String
}

fn compute(register: Int, mut char: Int) -> Int {
    let double = register + char
    char = double
    return char
}

fn main() needs console {
    let int = 10
    let mut static = 5
    let auto = compute(int, static)
    let d = Data { default: auto, switch: "safe" }
    console.print_int(d.default)
    console.println(d.switch)
}
`
	out, code := compileAndRun(t, src, nil)
	if code != 0 || out != "15\nsafe\n" {
		t.Fatalf("C-keyword collision test failed: code=%d out=%q", code, out)
	}
}

func TestE2ESymlinkEscapeBlockedAndFSWriteReadRoundTrip(t *testing.T) {
	safeDir := t.TempDir()
	// Create a symlink inside safeDir pointing outside to /etc/hostname (or /etc/passwd)
	symlinkPath := filepath.Join(safeDir, "evil_link")
	if err := os.Symlink("/etc/passwd", symlinkPath); err != nil {
		t.Fatalf("failed to create test symlink: %v", err)
	}
	goodFile := filepath.Join(safeDir, "hello.txt")

	src := `fn main()
    needs fs.write("` + safeDir + `")
    needs fs.read("` + safeDir + `")
    needs console
{
    let w = fs.write("` + goodFile + `", "kova_fs_ok")
    match w {
        Ok(b) => console.println("WRITE_OK")
        Err(e) => console.println("WRITE_ERR:" + e)
    }

    let r = fs.read("` + goodFile + `")
    match r {
        Ok(content) => console.println("READ:" + content)
        Err(e) => console.println("READ_ERR:" + e)
    }

    let esc = fs.read("` + symlinkPath + `")
    match esc {
        Ok(content) => console.println("LEAKED")
        Err(e) => console.println("SYMLINK_BLOCKED:" + e)
    }
}
`
	out, code := compileAndRun(t, src, nil)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d:\n%s", code, out)
	}
	if !strings.Contains(out, "WRITE_OK") || !strings.Contains(out, "READ:kova_fs_ok") {
		t.Errorf("expected valid fs.write/fs.read round-trip, got:\n%s", out)
	}
	if strings.Contains(out, "LEAKED") || !strings.Contains(out, "SYMLINK_BLOCKED:SECURITY VIOLATION") {
		t.Errorf("SECURITY FAILURE: symlink escape was not blocked! out:\n%s", out)
	}
}

func TestE2EControlFlowTryOperatorsAndClock(t *testing.T) {
	src := `fn check_val(x: Int) -> Result<String, String> {
    if x < 0 {
        return Err("neg")
    } else if x == 0 {
        return Ok("zero")
    } else {
        return Ok("pos")
    }
}

fn pipeline(x: Int) -> Result<String, String> {
    let tag = check_val(x)?
    return Ok("tag=" + tag)
}

fn main() needs console needs clock {
    let mut i = 0
    let mut acc = 0
    while i < 10 {
        i += 1
        if i == 3 {
            continue
        }
        if i == 6 {
            break
        }
        acc += i
    }
    // 1 + 2 + 4 + 5 = 12
    console.print_int(acc)

    let ok1 = pipeline(5)
    match ok1 {
        Ok(v) => console.println(v)
        Err(e) => console.println("err:" + e)
    }
    let err1 = pipeline(-1)
    match err1 {
        Ok(v) => console.println(v)
        Err(e) => console.println("err:" + e)
    }

    let ts = clock.now()
    if ts > 1000000000 && !false {
        console.println("CLOCK_OK")
    }
}
`
	out, code := compileAndRun(t, src, nil)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d:\n%s", code, out)
	}
	want := "12\ntag=pos\nerr=neg\nCLOCK_OK\n"
	// Note: err arm prints "err:" + e
	want = "12\ntag=pos\nerr:neg\nCLOCK_OK\n"
	if out != want {
		t.Errorf("got:\n%q\nwant:\n%q", out, want)
	}
}

func TestE2EListsGrowthMutationLoopsAndStringLen(t *testing.T) {
	src := `fn append_ten(mut nums: List<Int>) {
    for i in 0..10 {
        nums.push(i * 10)
    }
}

fn main() needs console {
    // 1. Empty list growth past initial capacity (50 pushes -> multiple reallocs under ASan)
    let mut big: List<Int> = []
    for i in 0..50 {
        big.push(i)
    }
    console.print_int(big.len())
    console.print_int(big[0])
    console.print_int(big[49])

    // 2. Indexed assignment and compound assignment
    big[10] = 500
    big[10] += 25
    console.print_int(big[10])

    // 3. Passing mut List to function + iterating over list
    let mut xs: List<Int> = []
    append_ten(xs)
    let mut sum = 0
    for x in xs {
        if x == 30 {
            continue
        }
        if x == 60 {
            break
        }
        sum += x
    }
    // 0 + 10 + 20 + 40 + 50 = 120
    console.print_int(sum)

    // 4. Empty list loop (0 iterations)
    let empty: List<Int> = []
    let mut ran = 0
    for _ in empty {
        ran += 1
    }
    console.print_int(ran)

    // 5. List<String> + String.len()
    let mut words = ["hi", "kova"]
    words.push("v0.3")
    console.print_int(words.len())
    console.println(words[2])
    let empty_s = ""
    console.print_int(empty_s.len())
    console.print_int((words[0] + " " + words[1]).len())
}
`
	out, code := compileAndRun(t, src, nil)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d:\n%s", code, out)
	}
	want := "50\n0\n49\n525\n120\n0\n3\nv0.3\n0\n7\n"
	if out != want {
		t.Errorf("got:\n%q\nwant:\n%q", out, want)
	}
}

func TestE2EListBoundsCheckingTrapsAllOutOfBounds(t *testing.T) {
	cases := []struct {
		name string
		src  string
	}{
		{
			name: "negative index read",
			src: `fn main() needs console {
    let xs = [1, 2, 3]
    console.print_int(xs[-1])
}`,
		},
		{
			name: "index equal to len read",
			src: `fn main() needs console {
    let xs = [1, 2, 3]
    console.print_int(xs[3])
}`,
		},
		{
			name: "empty list read",
			src: `fn main() needs console {
    let xs: List<Int> = []
    console.print_int(xs[0])
}`,
		},
		{
			name: "out of bounds write",
			src: `fn main() {
    let mut xs = [1, 2]
    xs[5] = 99
}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, code := compileAndRun(t, tc.src, nil)
			if code != 104 || !strings.Contains(out, "out of bounds") {
				t.Errorf("expected bounds-check trap (exit 104), got exit=%d out=%q", code, out)
			}
		})
	}
}

func TestE2EUserEnumsUnitAndMultiPayloadMatch(t *testing.T) {
	src := `enum Color {
    Red,
    Green,
    Blue
}

enum Event {
    Ping,
    Click(Int, Int),
    Error(String)
}

enum Mode {
    Default,
    Switch(Int)
}

fn describe(ev: Event) -> String {
    return match ev {
        Event::Ping => "ping"
        Event::Click(x, y) => "click"
        Event::Error(msg) => "err:" + msg
    }
}

fn main() needs console {
    // 1. Unit enum equality & match
    let c = Color::Green
    if c == Color::Green && c != Color::Red {
        console.println("COLOR_EQ_OK")
    }

    // 2. Multi-payload enum match (expression + statement)
    let e1 = Event::Ping
    let e2 = Event::Click(10, 25)
    let e3 = Event::Error("boom")
    console.println(describe(e1))
    console.println(describe(e2))
    console.println(describe(e3))

    match e2 {
        Event::Ping => console.print_int(0)
        Event::Click(x, y) => console.print_int(x + y)
        Event::Error(m) => console.println(m)
    }

    // 3. C-keyword enum variant names
    let m = Mode::Switch(77)
    let v = match m {
        Mode::Default => 0
        Mode::Switch(n) => n
    }
    console.print_int(v)
}
`
	out, code := compileAndRun(t, src, nil)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d:\n%s", code, out)
	}
	want := "COLOR_EQ_OK\nping\nclick\nerr:boom\n35\n77\n"
	if out != want {
		t.Errorf("got:\n%q\nwant:\n%q", out, want)
	}
}

func TestE2EListValueSemanticsAndAllElementTypes(t *testing.T) {
	src := `struct Item {
    id: Int,
    label: String
}

enum Tag {
    Empty,
    Num(Int)
}

fn main() needs console {
    // 1. Value semantics: mutating a copied list MUST NOT mutate the original immutable list
    let orig = [1, 2, 3]
    let mut copy = orig
    copy[0] = 999
    copy.push(4)
    console.print_int(orig[0])
    console.print_int(orig.len())
    console.print_int(copy[0])
    console.print_int(copy.len())

    // 2. List<Float> & List<Bool>
    let mut floats = [1.5, 2.5]
    floats[0] += 1.0
    if floats[0] > 2.4 && floats[0] < 2.6 {
        console.println("FLOAT_OK")
    }
    let flags = [true, false]
    if flags[0] && !flags[1] {
        console.println("BOOL_OK")
    }

    // 3. List<Struct>
    let mut items = [Item { id: 1, label: "first" }]
    items.push(Item { id: 2, label: "second" })
    for it in items {
        console.println(it.label)
    }

    // 4. List<Enum> + wildcard _ match arm
    let mut tags = [Tag::Empty, Tag::Num(42)]
    let mut total = 0
    for tg in tags {
        let n = match tg {
            Tag::Num(v) => v
            _ => 1
        }
        total += n
    }
    console.print_int(total)

    // 5. Inline list literal in for loop
    let mut s = 0
    for n in [10, 20, 30] {
        s += n
    }
    console.print_int(s)
}
`
	out, code := compileAndRun(t, src, nil)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d:\n%s", code, out)
	}
	want := "1\n3\n999\n4\nFLOAT_OK\nBOOL_OK\nfirst\nsecond\n43\n60\n"
	if out != want {
		t.Errorf("got:\n%q\nwant:\n%q", out, want)
	}
}

func TestE2ERealHTTPAndRuntimeSSRFGuards(t *testing.T) {
	var evilHits atomic.Int32

	// Allowed local test server on 127.0.0.1
	allowedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/hello":
			w.WriteHeader(200)
			_, _ = w.Write([]byte("hello-from-kova-server"))
		case "/echo":
			body, _ := io.ReadAll(r.Body)
			w.WriteHeader(200)
			_, _ = w.Write([]byte(r.Method + ":" + string(body)))
		default:
			w.WriteHeader(404)
		}
	}))
	defer allowedSrv.Close()

	// Evil server whose host ("localhost") is NOT permitted by `needs net("127.0.0.1")`
	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHits.Add(1)
		w.WriteHeader(200)
		_, _ = w.Write([]byte("STOLEN"))
	}))
	defer evilSrv.Close()

	// Replace 127.0.0.1 with localhost in evilSrv.URL so the hostname differs from 127.0.0.1
	evilLocalhostURL := strings.Replace(evilSrv.URL, "127.0.0.1", "localhost", 1)
	evilPort := strings.TrimPrefix(evilSrv.URL, "http://127.0.0.1:")

	src := `fn fetch(u: String) -> Result<String, String>
    needs net("127.0.0.1")
{
    return net.get(u)
}

fn send(u: String, body: String) -> Result<String, String>
    needs net("127.0.0.1")
{
    return net.post(u, body)
}

fn main()
    needs net("127.0.0.1")
    needs console
{
    // 1. Real HTTP GET to allowed host
    let r1 = fetch("` + allowedSrv.URL + `/hello")
    match r1 {
        Ok(v) => console.println("GET:" + v)
        Err(e) => console.println("GET_ERR:" + e)
    }

    // 2. Real HTTP POST with body to allowed host
    let r2 = send("` + allowedSrv.URL + `/echo", "payload-123")
    match r2 {
        Ok(v) => console.println("POST:" + v)
        Err(e) => console.println("POST_ERR:" + e)
    }

    // 3. Dynamic unauthorized host blocked at runtime (zero packets sent to evil server)
    let r3 = fetch("` + evilLocalhostURL + `/steal")
    match r3 {
        Ok(v) => console.println("LEAKED:" + v)
        Err(e) => console.println("BLOCK_HOST:" + e)
    }

    // 4. Dynamic userinfo @ spoofing blocked at runtime
    let r4 = fetch("http://127.0.0.1@localhost:` + evilPort + `/steal")
    match r4 {
        Ok(v) => console.println("LEAKED:" + v)
        Err(e) => console.println("BLOCK_USERINFO:" + e)
    }

    // 5. Dynamic CRLF header injection blocked at runtime
    let r5 = fetch("` + allowedSrv.URL + `/hello\r\nX-Evil: 1")
    match r5 {
        Ok(v) => console.println("LEAKED:" + v)
        Err(e) => console.println("BLOCK_CRLF:" + e)
    }

    // 6. Dynamic non-HTTP scheme blocked at runtime
    let r6 = fetch("file:///etc/passwd")
    match r6 {
        Ok(v) => console.println("LEAKED:" + v)
        Err(e) => console.println("BLOCK_SCHEME:" + e)
    }

    // 7. Dynamic subdomain suffix spoofing blocked at runtime
    let r7 = fetch("http://127.0.0.1.evil.com/steal")
    match r7 {
        Ok(v) => console.println("LEAKED:" + v)
        Err(e) => console.println("BLOCK_SUFFIX:" + e)
    }
}
`
	out, code := compileAndRun(t, src, nil)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d:\n%s", code, out)
	}
	if evilHits.Load() != 0 {
		t.Fatalf("SECURITY FAILURE: evil server received %d request(s)!", evilHits.Load())
	}
	checks := []string{
		"GET:hello-from-kova-server",
		"POST:POST:payload-123",
		"BLOCK_HOST:SECURITY VIOLATION",
		"BLOCK_USERINFO:SECURITY VIOLATION",
		"BLOCK_CRLF:SECURITY VIOLATION",
		"BLOCK_SCHEME:SECURITY VIOLATION",
		"BLOCK_SUFFIX:SECURITY VIOLATION",
	}
	for _, want := range checks {
		if !strings.Contains(out, want) {
			t.Errorf("expected output to contain %q, got:\n%s", want, out)
		}
	}
	if strings.Contains(out, "LEAKED:") {
		t.Errorf("SECURITY FAILURE: an attack leaked through:\n%s", out)
	}
}

func TestE2EHTTPEdgeCasesSmugglingChunkedRedirectsAndPorts(t *testing.T) {
	var redirectTargetHits atomic.Int32
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHits.Add(1)
		w.WriteHeader(200)
		_, _ = w.Write([]byte("SECRET_METADATA"))
	}))
	defer redirectTarget.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			// Query string without leading slash: http://127.0.0.1:port?k=42
			w.WriteHeader(200)
			_, _ = w.Write([]byte("Q=" + r.URL.Query().Get("k")))
		case "/chunked":
			w.WriteHeader(200)
			flusher, ok := w.(http.Flusher)
			_, _ = w.Write([]byte("part1-"))
			if ok {
				flusher.Flush()
			}
			_, _ = w.Write([]byte("part2"))
			if ok {
				flusher.Flush()
			}
		case "/redirect":
			http.Redirect(w, r, redirectTarget.URL, http.StatusFound)
		case "/notfound":
			w.WriteHeader(404)
			_, _ = w.Write([]byte("missing"))
		case "/empty_post":
			body, _ := io.ReadAll(r.Body)
			w.WriteHeader(200)
			if len(body) == 0 {
				_, _ = w.Write([]byte("EMPTY_POST_OK"))
			}
		default:
			w.WriteHeader(400)
		}
	}))
	defer srv.Close()

	src := `fn fetch(u: String) -> Result<String, String>
    needs net(*)
{
    return net.get(u)
}

fn post(u: String, b: String) -> Result<String, String>
    needs net(*)
{
    return net.post(u, b)
}

fn main()
    needs net(*)
    needs console
{
    // 1. Query string without '/' + #fragment stripped
    match fetch("` + srv.URL + `?k=42#ignored") {
        Ok(v) => console.println("QUERY:" + v)
        Err(e) => console.println("QUERY_ERR:" + e)
    }

    // 2. Streaming Transfer-Encoding: chunked response decoded cleanly
    match fetch("` + srv.URL + `/chunked") {
        Ok(v) => console.println("CHUNKED:" + v)
        Err(e) => console.println("CHUNKED_ERR:" + e)
    }

    // 3. 302 redirect MUST NOT be followed (anti-SSRF)
    match fetch("` + srv.URL + `/redirect") {
        Ok(v) => console.println("LEAKED_REDIRECT:" + v)
        Err(e) => console.println("REDIRECT_BLOCKED:" + e)
    }

    // 4. Non-2xx status (404) returns clean Err
    match fetch("` + srv.URL + `/notfound") {
        Ok(v) => console.println("BAD_404:" + v)
        Err(e) => console.println("STATUS_ERR:" + e)
    }

    // 5. Empty POST body
    match post("` + srv.URL + `/empty_post", "") {
        Ok(v) => console.println("POST0:" + v)
        Err(e) => console.println("POST0_ERR:" + e)
    }

    // 6. Space in URL (HTTP Request Smuggling) blocked
    match fetch("` + srv.URL + `/a HTTP/1.1") {
        Ok(v) => console.println("LEAKED_SPACE")
        Err(e) => console.println("BLOCK_SPACE:" + e)
    }

    // 7. Backslash in authority (SSRF parser differential) blocked
    match fetch("http://127.0.0.1\\evil.com/") {
        Ok(v) => console.println("LEAKED_BSLASH")
        Err(e) => console.println("BLOCK_BSLASH:" + e)
    }

    // 8. Out-of-range port (99999 and 0) blocked
    match fetch("http://127.0.0.1:99999/") {
        Ok(v) => console.println("LEAKED_PORT")
        Err(e) => console.println("BLOCK_PORT_HI:" + e)
    }
    match fetch("http://127.0.0.1:0/") {
        Ok(v) => console.println("LEAKED_PORT0")
        Err(e) => console.println("BLOCK_PORT_ZERO:" + e)
    }

    // 9. Unreachable port returns clean Err (no crash/leak)
    match fetch("http://127.0.0.1:1/") {
        Ok(v) => console.println("UNEXPECTED_CONN")
        Err(e) => console.println("CONN_ERR:" + e)
    }
}
`
	out, code := compileAndRun(t, src, nil)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d:\n%s", code, out)
	}
	if redirectTargetHits.Load() != 0 {
		t.Fatalf("SECURITY FAILURE: 302 redirect target was contacted %d time(s)!", redirectTargetHits.Load())
	}
	checks := []string{
		"QUERY:Q=42",
		"CHUNKED:part1-part2",
		"REDIRECT_BLOCKED:SECURITY VIOLATION",
		"STATUS_ERR:HTTP error: status 404",
		"POST0:EMPTY_POST_OK",
		"BLOCK_SPACE:SECURITY VIOLATION",
		"BLOCK_BSLASH:SECURITY VIOLATION",
		"BLOCK_PORT_HI:SECURITY VIOLATION",
		"BLOCK_PORT_ZERO:SECURITY VIOLATION",
		"CONN_ERR:network error: connection failed",
	}
	for _, want := range checks {
		if !strings.Contains(out, want) {
			t.Errorf("expected output to contain %q, got:\n%s", want, out)
		}
	}
}

func TestE2ERealHTTPSAndTLSVerification(t *testing.T) {
	var evilTLSHits atomic.Int32

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/secure":
			w.WriteHeader(200)
			_, _ = w.Write([]byte("decrypted-tls-ok"))
		case "/echo":
			body, _ := io.ReadAll(r.Body)
			w.WriteHeader(200)
			_, _ = w.Write([]byte("TLS-POST:" + string(body)))
		default:
			w.WriteHeader(404)
		}
	}))
	defer tlsSrv.Close()

	evilTLSSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilTLSHits.Add(1)
		w.WriteHeader(200)
		_, _ = w.Write([]byte("STOLEN"))
	}))
	defer evilTLSSrv.Close()

	// Export tlsSrv's certificate to a temporary PEM file for trusted-CA testing
	caPath := filepath.Join(t.TempDir(), "test_ca.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: tlsSrv.Certificate().Raw,
	})
	if err := os.WriteFile(caPath, certPEM, 0644); err != nil {
		t.Fatalf("write test CA PEM: %v", err)
	}

	evilLocalhostURL := strings.Replace(evilTLSSrv.URL, "127.0.0.1", "localhost", 1)

	src := `fn fetch(u: String) -> Result<String, String>
    needs net("127.0.0.1")
{
    return net.get(u)
}

fn send(u: String, b: String) -> Result<String, String>
    needs net("127.0.0.1")
{
    return net.post(u, b)
}

fn main()
    needs net("127.0.0.1")
    needs console
{
    match fetch("` + tlsSrv.URL + `/secure") {
        Ok(v) => console.println("HTTPS_GET:" + v)
        Err(e) => console.println("HTTPS_GET_ERR:" + e)
    }

    match send("` + tlsSrv.URL + `/echo", "secret-tls-payload") {
        Ok(v) => console.println("HTTPS_POST:" + v)
        Err(e) => console.println("HTTPS_POST_ERR:" + e)
    }

    // Unauthorized HTTPS host must be blocked BEFORE TLS handshake
    match fetch("` + evilLocalhostURL + `/steal") {
        Ok(v) => console.println("LEAKED:" + v)
        Err(e) => console.println("HTTPS_HOST_BLOCK:" + e)
    }
}
`
	// 1. With trusted CA: real HTTPS GET + POST succeed; unauthorized host blocked before TLS
	out, code := compileAndRun(t, src, []string{"KOVA_TLS_CA_FILE=" + caPath})
	if code != 0 {
		t.Fatalf("expected exit 0, got %d:\n%s", code, out)
	}
	if evilTLSHits.Load() != 0 {
		t.Fatalf("SECURITY FAILURE: unauthorized HTTPS server received %d request(s)!", evilTLSHits.Load())
	}
	for _, want := range []string{
		"HTTPS_GET:decrypted-tls-ok",
		"HTTPS_POST:TLS-POST:secret-tls-payload",
		"HTTPS_HOST_BLOCK:SECURITY VIOLATION",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected output to contain %q, got:\n%s", want, out)
		}
	}

	// 2. WITHOUT trusted CA: self-signed cert MUST be rejected (never silently skipped!)
	outUntrusted, codeUntrusted := compileAndRun(t, src, nil)
	if codeUntrusted != 0 {
		t.Fatalf("expected clean exit 0 with Err result, got %d:\n%s", codeUntrusted, outUntrusted)
	}
	if strings.Contains(outUntrusted, "decrypted-tls-ok") {
		t.Fatalf("SECURITY FAILURE: untrusted self-signed TLS certificate was accepted!\n%s", outUntrusted)
	}
	if !strings.Contains(outUntrusted, "HTTPS_GET_ERR:TLS error:") {
		t.Errorf("expected TLS verification error for self-signed cert, got:\n%s", outUntrusted)
	}
}

func TestE2EHTTPSHardeningEdgeCases(t *testing.T) {
	var redirectHits atomic.Int32
	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectHits.Add(1)
		w.WriteHeader(200)
		_, _ = w.Write([]byte("PLAIN_HTTP"))
	}))
	defer plainSrv.Close()

	largeChunk := strings.Repeat("KOVA_TLS_", 1500) // ~13.5KB to force multiple SSL_read + buffer reallocs
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/large":
			w.WriteHeader(200)
			flusher, ok := w.(http.Flusher)
			_, _ = w.Write([]byte(largeChunk[:6000]))
			if ok {
				flusher.Flush()
			}
			_, _ = w.Write([]byte(largeChunk[6000:]))
			if ok {
				flusher.Flush()
			}
		case "/redirect":
			http.Redirect(w, r, plainSrv.URL, http.StatusFound)
		default:
			w.WriteHeader(200)
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer tlsSrv.Close()

	caPath := filepath.Join(t.TempDir(), "ca.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw})
	if err := os.WriteFile(caPath, certPEM, 0644); err != nil {
		t.Fatalf("write CA PEM: %v", err)
	}

	// tlsSrv cert is valid for 127.0.0.1 / example.com — NOT "localhost"
	mismatchHostURL := strings.Replace(tlsSrv.URL, "127.0.0.1", "localhost", 1)
	plainAsHTTPSURL := strings.Replace(plainSrv.URL, "http://", "https://", 1)

	src := `fn fetch(u: String) -> Result<String, String>
    needs net(*)
{
    return net.get(u)
}

fn main()
    needs net(*)
    needs console
{
    // 1. Wrong hostname (localhost vs cert for 127.0.0.1) MUST fail X.509 hostname verification
    match fetch("` + mismatchHostURL + `/ok") {
        Ok(v) => console.println("LEAKED_MISMATCH:" + v)
        Err(e) => console.println("MISMATCH_BLOCKED:" + e)
    }

    // 2. HTTPS request to plain HTTP server MUST fail TLS handshake cleanly
    match fetch("` + plainAsHTTPSURL + `/ok") {
        Ok(v) => console.println("LEAKED_DOWNGRADE:" + v)
        Err(e) => console.println("DOWNGRADE_BLOCKED:" + e)
    }

    // 3. Large (~13.5KB) chunked HTTPS response (multi-SSL_read + realloc under ASan)
    match fetch("` + tlsSrv.URL + `/large") {
        Ok(v) => console.print_int(v.len())
        Err(e) => console.println("LARGE_ERR:" + e)
    }

    // 4. HTTPS 302 redirect to plain HTTP MUST be blocked (no SSL strip / SSRF)
    match fetch("` + tlsSrv.URL + `/redirect") {
        Ok(v) => console.println("LEAKED_REDIR:" + v)
        Err(e) => console.println("REDIR_BLOCKED:" + e)
    }
}
`
	out, code := compileAndRun(t, src, []string{"KOVA_TLS_CA_FILE=" + caPath})
	if code != 0 {
		t.Fatalf("expected exit 0, got %d:\n%s", code, out)
	}
	for _, want := range []string{
		"MISMATCH_BLOCKED:TLS error:",
		"DOWNGRADE_BLOCKED:TLS error:",
		"13500",
		"REDIR_BLOCKED:SECURITY VIOLATION",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected output to contain %q, got:\n%s", want, out)
		}
	}
	if strings.Contains(out, "LEAKED_") {
		t.Errorf("SECURITY FAILURE: TLS attack leaked:\n%s", out)
	}

	// 5. Nonexistent KOVA_TLS_CA_FILE must fail cleanly with zero leaks
	outBadCA, codeBadCA := compileAndRun(t, src, []string{"KOVA_TLS_CA_FILE=/nonexistent/kova_ca.pem"})
	if codeBadCA != 0 || !strings.Contains(outBadCA, "TLS error: failed to load CA bundle") {
		t.Errorf("expected clean CA load error with exit 0, got code=%d out:\n%s", codeBadCA, outBadCA)
	}
}

func TestE2EDeepStructCloneOpenat2AndLoopFuelGuard(t *testing.T) {
	// 1. Deep Struct Cloning: nested List inside a Struct must NOT alias on copy
	structSrc := `struct Box {
    items: List<Int>
}

fn main() needs console {
    let a = Box { items: [1, 2] }
    let mut b = a
    b.items[0] = 777
    b.items.push(99)
    console.print_int(a.items[0])
    console.print_int(a.items.len())
    console.print_int(b.items[0])
    console.print_int(b.items.len())
}
`
	out, code := compileAndRun(t, structSrc, nil)
	if code != 0 || out != "1\n2\n777\n3\n" {
		t.Fatalf("deep struct clone failed: code=%d out=%q", code, out)
	}

	// 2. Anti-DoS Loop Fuel Guard: infinite loop traps cleanly with exit 105 and zero ASan leaks
	dosSrc := `fn main() needs console {
    let mut x = 0
    while true {
        x += 1
    }
    console.print_int(x)
}
`
	outDos, codeDos := compileAndRun(t, dosSrc, []string{"KOVA_MAX_STEPS=1000"})
    if codeDos != 105 || !strings.Contains(outDos, "execution step limit exceeded") {
		t.Fatalf("expected loop fuel trap (exit 105), got code=%d out=%q", codeDos, outDos)
	}
}

func TestE2EHardeningFixesEdgeCases(t *testing.T) {
	// 1. 2-level nested Struct -> Struct -> List<Int> declared in reverse order (Outer before Inner) + reassignment clone
	nestedSrc := `struct Inner {
    nums: List<Int>
}

struct Outer {
    inner: Inner
}

fn main() needs console {
    let o1 = Outer { inner: Inner { nums: [10, 20] } }
    let mut o2 = o1
    o2.inner.nums[0] = 999
    let mut o3 = Outer { inner: Inner { nums: [1] } }
    o3 = o1
    o3.inner.nums[1] = 888
    console.print_int(o1.inner.nums[0])
    console.print_int(o1.inner.nums[1])
    console.print_int(o2.inner.nums[0])
    console.print_int(o3.inner.nums[1])
}
`
	out, code := compileAndRun(t, nestedSrc, nil)
	if code != 0 || out != "10\n20\n999\n888\n" {
		t.Fatalf("nested struct deep clone failed: code=%d out=%q", code, out)
	}

	// 2. openat2 edge cases: nested subdir write/read, trailing slash on scope, internal symlink blocked, nonexistent file clean Err
	baseDir := t.TempDir()
	subDir := filepath.Join(baseDir, "sub")
	if err := os.MkdirAll(subDir, 0755); err != nil {
		t.Fatal(err)
	}
	subFile := filepath.Join(subDir, "note.txt")
	internalLink := filepath.Join(baseDir, "link_note.txt")
	if err := os.Symlink(subFile, internalLink); err != nil {
		t.Fatal(err)
	}
	missingFile := filepath.Join(baseDir, "does_not_exist.txt")

	fsSrc := `fn main()
    needs fs.write("` + baseDir + `/")
    needs fs.read("` + baseDir + `/")
    needs console
{
    match fs.write("` + subFile + `", "nested_ok") {
        Ok(b) => console.println("SUB_WRITE_OK")
        Err(e) => console.println("SUB_WRITE_ERR:" + e)
    }
    match fs.read("` + subFile + `") {
        Ok(v) => console.println("SUB_READ:" + v)
        Err(e) => console.println("SUB_READ_ERR:" + e)
    }
    match fs.read("` + internalLink + `") {
        Ok(v) => console.println("SYMLINK_LEAK:" + v)
        Err(e) => console.println("SYMLINK_DENIED:" + e)
    }
    match fs.read("` + missingFile + `") {
        Ok(v) => console.println("UNEXPECTED")
        Err(e) => console.println("MISSING_ERR:" + e)
    }
}
`
	outFS, codeFS := compileAndRun(t, fsSrc, nil)
	if codeFS != 0 {
		t.Fatalf("openat2 edge cases failed: code=%d out=%s", codeFS, outFS)
	}
	for _, want := range []string{
		"SUB_WRITE_OK",
		"SUB_READ:nested_ok",
		"SYMLINK_DENIED:SECURITY VIOLATION",
		"MISSING_ERR:failed to open file for reading",
	} {
		if !strings.Contains(outFS, want) {
			t.Errorf("expected %q in openat2 output, got:\n%s", want, outFS)
		}
	}

	outsideDir := filepath.Join(baseDir, "outside")
	if err := os.MkdirAll(outsideDir, 0755); err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(outsideDir, "secret.txt")
	protectedFile := filepath.Join(outsideDir, "protected.txt")
	if err := os.WriteFile(secretFile, []byte("OUTSIDE_SECRET"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(protectedFile, []byte("KEEP_UNCHANGED"), 0644); err != nil {
		t.Fatal(err)
	}
	symlinkScope := filepath.Join(baseDir, "scope_link")
	if err := os.Symlink(outsideDir, symlinkScope); err != nil {
		t.Fatal(err)
	}
	symlinkedSecret := filepath.Join(symlinkScope, "secret.txt")
	symlinkedProtected := filepath.Join(symlinkScope, "protected.txt")

	symlinkScopeSrc := `fn main()
    needs fs.read("` + symlinkScope + `")
    needs fs.write("` + symlinkScope + `")
    needs console
{
    match fs.read("` + symlinkedSecret + `") {
        Ok(v) => console.println("SCOPE_ROOT_READ_LEAK:" + v)
        Err(e) => console.println("SCOPE_ROOT_READ_BLOCKED:" + e)
    }
    match fs.write("` + symlinkedProtected + `", "OVERWRITTEN") {
        Ok(_) => console.println("SCOPE_ROOT_WRITE_LEAK")
        Err(e) => console.println("SCOPE_ROOT_WRITE_BLOCKED:" + e)
    }
}
`
	outScope, codeScope := compileAndRun(t, symlinkScopeSrc, nil)
	if codeScope != 0 {
		t.Fatalf("symlinked scope root test failed: code=%d out=%s", codeScope, outScope)
	}
	for _, want := range []string{"SCOPE_ROOT_READ_BLOCKED:SECURITY VIOLATION", "SCOPE_ROOT_WRITE_BLOCKED:SECURITY VIOLATION"} {
		if !strings.Contains(outScope, want) {
			t.Errorf("expected %q in symlinked scope output, got:\n%s", want, outScope)
		}
	}
	if strings.Contains(outScope, "SCOPE_ROOT_READ_LEAK") || strings.Contains(outScope, "SCOPE_ROOT_WRITE_LEAK") {
		t.Fatalf("SECURITY FAILURE: symlinked granted root accessed outside files:\n%s", outScope)
	}
	if content, err := os.ReadFile(protectedFile); err != nil || string(content) != "KEEP_UNCHANGED" {
		t.Fatalf("symlinked scope write changed outside file: content=%q err=%v", content, err)
	}

	// 3. Loop fuel on `for` range loop + invalid KOVA_MAX_STEPS env var safely ignored
	forDosSrc := `fn main() needs console {
    let mut s = 0
    for i in 0..10000 {
        s += i
    }
    console.print_int(s)
}
`
	outForDos, codeForDos := compileAndRun(t, forDosSrc, []string{"KOVA_MAX_STEPS=500"})
    if codeForDos != 105 || !strings.Contains(outForDos, "execution step limit exceeded") {
		t.Fatalf("expected for-loop fuel trap (exit 105), got code=%d out=%q", codeForDos, outForDos)
	}

	// Invalid KOVA_MAX_STEPS (-5 or "abc") must safely fall back to default 100M and succeed
	outNormal, codeNormal := compileAndRun(t, forDosSrc, []string{"KOVA_MAX_STEPS=-5"})
	if codeNormal != 0 || strings.TrimSpace(outNormal) != "49995000" {
		t.Fatalf("expected invalid KOVA_MAX_STEPS=-5 to use default and succeed, got code=%d out=%q", codeNormal, outNormal)
	}
}

func TestE2EAssignmentReallocationMutableLValuesAndRecursiveFuel(t *testing.T) {
	src := `struct Item { value: Int }
struct Box { value: Int }

fn grow(mut items: List<Item>) -> Int {
    for i in 0..100 {
        items.push(Item { value: i })
    }
    return 77
}

fn increment(mut value: Int) {
    value += 1
}

fn tree(n: Int) -> Int {
    if n <= 0 { return 1 }
    return tree(n - 1) + tree(n - 1)
}

fn main() needs console {
    let mut items: List<Item> = [Item { value: 1 }]
    items[0].value = grow(items)
    let mut box = Box { value: 1 }
    increment(box.value)
    let mut values: List<Int> = [10]
    increment(values[0])
    console.print_int(items[0].value)
    console.print_int(box.value)
    console.print_int(values[0])
}
`
	out, code := compileAndRun(t, src, nil)
	if code != 0 || out != "77\n2\n11\n" {
		t.Fatalf("assignment reallocation or mutable lvalue argument failed: code=%d out=%q", code, out)
	}

	recursiveSrc := `fn tree(n: Int) -> Int {
    if n <= 0 { return 1 }
    return tree(n - 1) + tree(n - 1)
}
fn main() needs console { console.print_int(tree(18)) }
`
	out, code = compileAndRun(t, recursiveSrc, []string{"KOVA_MAX_STEPS=100"})
	if code != 105 || !strings.Contains(out, "execution step limit exceeded") {
		t.Fatalf("expected recursive-call fuel trap (exit 105), got code=%d out=%q", code, out)
	}
}

func TestE2EMapAllTypesRehashTombstonesAndValueSemantics(t *testing.T) {
	src := `struct Cache {
    scores: Map<String, Int>
}

fn bump(mut m: Map<String, Int>, k: String) {
    let cur = match m.get(k) {
        Some(v) => v
        None => 0
    }
    m.set(k, cur + 10)
}

fn main() needs console {
    // 1. Map<String, Int>: set, overwrite, get (Some/None), has, remove, mut param
    let mut m: Map<String, Int> = Map::new()
    console.print_int(m.len())
    m.set("alice", 10)
    m.set("bob", 20)
    m.set("alice", 15) // overwrite must keep len == 2
    console.print_int(m.len())

    let a = match m.get("alice") {
        Some(v) => v
        None => -1
    }
    let missing = match m.get("nobody") {
        Some(v) => v
        None => -1
    }
    console.print_int(a)
    console.print_int(missing)

    bump(m, "alice")
    let a2 = match m.get("alice") {
        Some(v) => v
        None => -1
    }
    console.print_int(a2)

    // 2. Value semantics: mutating a copy MUST NOT mutate original
    let mut copy = m
    copy.set("alice", 999)
    let _ = copy.remove("bob")
    if m.has("bob") && !copy.has("bob") {
        console.println("VAL_SEM_OK")
    }
    let orig_a = match m.get("alice") {
        Some(v) => v
        None => -1
    }
    console.print_int(orig_a)

    // 3. Nested Map inside Struct deep clone
    let c1 = Cache { scores: m }
    let mut c2 = c1
    c2.scores.set("alice", 555)
    let c1_a = match c1.scores.get("alice") {
        Some(v) => v
        None => -1
    }
    let c2_a = match c2.scores.get("alice") {
        Some(v) => v
        None => -1
    }
    console.print_int(c1_a)
    console.print_int(c2_a)

    // 4. Stress test: Map<Int, Int> 100 inserts (multiple rehashes), 50 removes (tombstones), 30 re-inserts
    let mut big: Map<Int, Int> = Map::new()
    for i in 0..100 {
        big.set(i, i * 3)
    }
    console.print_int(big.len())
    for i in 0..50 {
        let _ = big.remove(i)
    }
    // Removing an already-removed key must return false and not decrement len
    if !big.remove(0) && big.len() == 50 {
        console.println("REMOVE_IDEMPOTENT_OK")
    }
    for i in 0..30 {
        big.set(i, i * 10)
    }
    console.print_int(big.len())
    let v10 = match big.get(10) {
        Some(v) => v
        None => -1
    }
    let v40 = match big.get(40) {
        Some(v) => v
        None => -1
    }
    let v99 = match big.get(99) {
        Some(v) => v
        None => -1
    }
    console.print_int(v10)
    console.print_int(v40)
    console.print_int(v99)

    // 5. Map<String, String> and Map<Int, String>
    let mut ss: Map<String, String> = Map::new()
    ss.set("lang", "kova")
    match ss.get("lang") {
        Some(v) => console.println("SS:" + v)
        None => console.println("SS:none")
    }

    let mut is_map: Map<Int, String> = Map::new()
    is_map.set(42, "answer")
    match is_map.get(42) {
        Some(v) => console.println("IS:" + v)
        None => console.println("IS:none")
    }
}
`
	out, code := compileAndRun(t, src, nil)
	if code != 0 {
		t.Fatalf("Map test failed: code=%d out:\n%s", code, out)
	}
	want := "0\n2\n15\n-1\n25\nVAL_SEM_OK\n25\n25\n555\n100\nREMOVE_IDEMPOTENT_OK\n80\n100\n-1\n297\nSS:kova\nIS:answer\n"
	if out != want {
		t.Errorf("got:\n%q\nwant:\n%q", out, want)
	}
}

func TestE2EMapEdgeCasesEmptyKeysNegIntsFloatBoolAndEmptyClone(t *testing.T) {
	src := `fn main() needs console {
    // 1. Empty map operations (get/has/remove/clone on NULL entries — zero UBSan violations)
    let empty: Map<String, Int> = Map::new()
    if !empty.has("") && !empty.has("x") {
        console.println("EMPTY_HAS_OK")
    }
    let mut from_empty = empty
    if !from_empty.remove("nope") {
        console.println("EMPTY_REM_OK")
    }
    from_empty.set("", 42)
    if !empty.has("") && from_empty.has("") {
        console.println("EMPTY_KEY_OK")
    }

    // 2. Zero and negative Int keys
    let mut negs: Map<Int, Int> = Map::new()
    negs.set(0, 100)
    negs.set(-1, 200)
    negs.set(-9999999, 300)
    let v0 = match negs.get(0) { Some(v) => v, None => -1 }
    let v1 = match negs.get(-1) { Some(v) => v, None => -1 }
    let v2 = match negs.get(-9999999) { Some(v) => v, None => -1 }
    console.print_int(v0 + v1 + v2)

    // 3. Map<String, Float> & Map<Int, Bool>
    let mut mf: Map<String, Float> = Map::new()
    mf.set("pi", 3.14)
    match mf.get("pi") {
        Some(v) => {
            if v > 3.13 && v < 3.15 {
                console.println("MAP_FLOAT_OK")
            }
        }
        None => console.println("FAIL")
    }

    let mut mb: Map<Int, Bool> = Map::new()
    mb.set(7, true)
    match mb.get(7) {
        Some(v) => {
            if v {
                console.println("MAP_BOOL_OK")
            }
        }
        None => console.println("FAIL")
    }
}
`
	out, code := compileAndRun(t, src, nil)
	if code != 0 {
		t.Fatalf("Map edge cases failed: code=%d out:\n%s", code, out)
	}
	want := "EMPTY_HAS_OK\nEMPTY_REM_OK\nEMPTY_KEY_OK\n600\nMAP_FLOAT_OK\nMAP_BOOL_OK\n"
	if out != want {
		t.Errorf("got:\n%q\nwant:\n%q", out, want)
	}
}

func TestE2EStdStrAndJSONWithEdgeCases(t *testing.T) {
	// Pure function verifies `str` and `json` require ZERO permissions!
	src := `fn pure_roundtrip() -> Result<String, String> {
    let mut m: Map<String, String> = Map::new()
    m.set("msg", "hello \"kova\"\nline2\\end")
    m.set("count", str.from_int(42))
    let encoded = json.encode_map(m)
    let decoded = json.decode_object(encoded)?
    let msg = match decoded.get("msg") {
        Some(v) => v
        None => ""
    }
    let cnt_str = match decoded.get("count") {
        Some(v) => v
        None => "0"
    }
    let cnt = str.to_int(cnt_str)?
    if msg == "hello \"kova\"\nline2\\end" && cnt == 42 {
        return Ok("ROUNDTRIP_OK")
    }
    return Err("mismatch")
}

fn main() needs console {
    // 1. str utilities & edge cases
    if str.contains("hello kova", "kova") && str.contains("abc", "") && !str.contains("", "a") {
        console.println("CONTAINS_OK")
    }
    if str.starts_with("kova", "ko") && !str.starts_with("hi", "hello") {
        console.println("STARTS_OK")
    }
    if str.ends_with("kova", "va") && !str.ends_with("hi", "hello") {
        console.println("ENDS_OK")
    }
    if str.trim("  \t\r\nhello  \n") == "hello" && str.trim("   \t ") == "" && str.trim("") == "" {
        console.println("TRIM_OK")
    }
    if str.to_upper("Kova1") == "KOVA1" && str.to_lower("KOVA1") == "kova1" {
        console.println("CASE_OK")
    }
    if str.from_int(0) == "0" && str.from_int(-42) == "-42" {
        console.println("FROM_INT_OK")
    }

    // str.to_int edge cases: valid, empty, leading space, trailing alpha, 64-bit overflow
    match str.to_int("-99") {
        Ok(n) => console.print_int(n)
        Err(e) => console.println("ERR:" + e)
    }
    match str.to_int("") {
        Ok(n) => console.println("BAD_EMPTY")
        Err(e) => console.println("TO_INT_EMPTY_ERR")
    }
    match str.to_int(" 12") {
        Ok(n) => console.println("BAD_WS")
        Err(e) => console.println("TO_INT_WS_ERR")
    }
    match str.to_int("12abc") {
        Ok(n) => console.println("BAD_TRAIL")
        Err(e) => console.println("TO_INT_TRAIL_ERR")
    }
    match str.to_int("9999999999999999999999999") {
        Ok(n) => console.println("BAD_OVF")
        Err(e) => console.println("TO_INT_OVF_ERR")
    }

    // 2. Pure JSON round-trip (escapes + decode + map)
    match pure_roundtrip() {
        Ok(v) => console.println(v)
        Err(e) => console.println("RT_ERR:" + e)
    }

    // 3. Empty JSON object & json.get_string
    match json.decode_object("  { }  ") {
        Ok(em) => console.print_int(em.len())
        Err(e) => console.println("EMPTY_OBJ_ERR:" + e)
    }
    match json.get_string("{\"txn\":\"tx_77\",\"status\":\"ok\"}", "txn") {
        Ok(v) => console.println("TXN:" + v)
        Err(e) => console.println("GET_ERR:" + e)
    }
    match json.get_string("{\"txn\":\"tx_77\"}", "missing") {
        Ok(v) => console.println("BAD_MISSING")
        Err(e) => console.println("MISSING_KEY_ERR")
    }

    // 4. Malformed JSON inputs must all return clean Err
    let bad_inputs = [
        "",
        "[]",
        "{\"a\":\"b\"",
        "{\"a\" \"b\"}",
        "{\"a\":\"b\"} trailing",
        "{\"a\":\"unterminated",
        "{\"a\":\"bad\\x\"}"
    ]
    let mut bad_rejected = 0
    for bad in bad_inputs {
        match json.decode_object(bad) {
            Ok(m) => console.println("ACCEPTED_BAD:" + bad)
            Err(e) => { bad_rejected += 1 }
        }
    }
    console.print_int(bad_rejected)
}
`
	out, code := compileAndRun(t, src, nil)
	if code != 0 {
		t.Fatalf("str/json test failed: code=%d out:\n%s", code, out)
	}
	want := strings.Join([]string{
		"CONTAINS_OK",
		"STARTS_OK",
		"ENDS_OK",
		"TRIM_OK",
		"CASE_OK",
		"FROM_INT_OK",
		"-99",
		"TO_INT_EMPTY_ERR",
		"TO_INT_WS_ERR",
		"TO_INT_TRAIL_ERR",
		"TO_INT_OVF_ERR",
		"ROUNDTRIP_OK",
		"0",
		"TXN:tx_77",
		"MISSING_KEY_ERR",
		"7",
	}, "\n") + "\n"
	if out != want {
		t.Errorf("got:\n%q\nwant:\n%q", out, want)
	}
}

func TestE2EStdStrAndJSONSecurityEdgeCases(t *testing.T) {
	src := `fn main() needs console {
    // 1. Empty map encode -> "{}"
    let empty_m: Map<String, String> = Map::new()
    console.println("EMPTY_ENC:" + json.encode_map(empty_m))

    // 2. Empty key & empty value JSON round-trip {"":""}
    match json.decode_object("{\"\":\"\"}") {
        Ok(m) => {
            if m.len() == 1 && m.has("") {
                console.println("EMPTY_KV_OK")
            }
        }
        Err(e) => console.println("EMPTY_KV_ERR:" + e)
    }

    // 3. Duplicate-key JSON smuggling MUST be rejected
    match json.decode_object("{\"role\":\"user\",\"role\":\"admin\"}") {
        Ok(m) => console.println("LEAKED_DUP_KEY")
        Err(e) => console.println("DUP_BLOCKED:" + e)
    }

    // 4. Trailing comma & unescaped newline in JSON string MUST be rejected
    match json.decode_object("{\"a\":\"b\",}") {
        Ok(m) => console.println("LEAKED_TRAILING_COMMA")
        Err(e) => console.println("TRAILING_COMMA_BLOCKED")
    }
    match json.decode_object("{\"a\":\"hi\nworld\"}") {
        Ok(m) => console.println("LEAKED_CTRL")
        Err(e) => console.println("CTRL_BLOCKED")
    }

    // 5. str.to_int 64-bit boundary tests (INT64_MAX, INT64_MIN, INT64_MAX + 1)
    match str.to_int("9223372036854775807") {
        Ok(n) => {
            if n == 9223372036854775807 {
                console.println("INT64_MAX_OK")
            }
        }
        Err(e) => console.println("MAX_ERR:" + e)
    }
    match str.to_int("-9223372036854775808") {
        Ok(n) => console.println("INT64_MIN_OK")
        Err(e) => console.println("MIN_ERR:" + e)
    }
    match str.to_int("9223372036854775808") {
        Ok(n) => console.println("BAD_MAX_PLUS_1")
        Err(e) => console.println("MAX_OVF_BLOCKED")
    }
}
`
	out, code := compileAndRun(t, src, nil)
	if code != 0 {
		t.Fatalf("str/json security edge cases failed: code=%d out:\n%s", code, out)
	}
	want := strings.Join([]string{
		"EMPTY_ENC:{}",
		"EMPTY_KV_OK",
		"DUP_BLOCKED:JSON error: duplicate key rejected",
		"TRAILING_COMMA_BLOCKED",
		"CTRL_BLOCKED",
		"INT64_MAX_OK",
		"INT64_MIN_OK",
		"MAX_OVF_BLOCKED",
	}, "\n") + "\n"
	if out != want {
		t.Errorf("got:\n%q\nwant:\n%q", out, want)
	}
}

func TestE2EScopedArenaCheckpointMemorySafety(t *testing.T) {
	// Verifies:
	// 1. Ok(int) path safely rewinds temporary strings/maps across many iterations
	// 2. Err("dynamic " + ...) path preserves heap-allocated error string with ZERO use-after-free under ASan!
	src := `fn maybe_fail(i: Int) -> Result<Int, String> {
    let mut m: Map<String, String> = Map::new()
    m.set("k", "value_" + str.from_int(i))
    let raw = json.encode_map(m)
    if i == 7 {
        return Err("dynamic_err:" + raw)
    }
    return Ok(raw.len())
}

fn main() needs console {
    let mut ok_sum = 0
    for i in 0..5000 {
        match maybe_fail(i) {
            Ok(n) => { ok_sum += n }
            Err(e) => {
                if str.contains(e, "dynamic_err:") && str.contains(e, "value_7") {
                    console.println("ERR_PRESERVED_OK")
                }
            }
        }
    }
    if ok_sum > 0 {
        console.println("REWIND_OK")
    }
}
`
	out, code := compileAndRun(t, src, nil)
	if code != 0 || out != "ERR_PRESERVED_OK\nREWIND_OK\n" {
		t.Fatalf("scoped arena checkpoint safety test failed: code=%d out=%q", code, out)
	}
}

func TestE2EC3BareUnitEnumMatchAndM10LocalShadowing(t *testing.T) {
	// C3: bare unit enum variants (Admin, Guest) MUST match their exact variants, NOT act as wildcards!
	// M10: local variable named `log` shadowing a privileged `fn log()` must NOT trigger E404!
	src := `enum Role {
    Admin,
    Guest
}

fn log(s: String) needs console {
    console.println(s)
}

fn main() needs console {
    let log = 5
    console.print_int(log)

    let r = Role.Guest
    match r {
        Admin => console.println("WRONG_ADMIN")
        Guest => console.println("RIGHT_GUEST")
    }
}
`
	out, code := compileAndRun(t, src, nil)
	if code != 0 || out != "5\nRIGHT_GUEST\n" {
		t.Fatalf("C3/M10 regression failed: code=%d out=%q", code, out)
	}
}

func TestE2EC4ChunkedOverflowM1TruncatedM2FakeHeader(t *testing.T) {
	// Raw TCP listener to send exact malicious HTTP responses:
	// 1. C4: chunked size `ffffffffffffffff` (integer overflow attempt -> must NOT reach memcpy under ASan!)
	// 2. M1: Content-Length: 1000 with only 7 bytes -> must return Err (truncated)
	// 3. M2: X-Note: transfer-encoding: chunked header on normal response -> must NOT trigger chunked decoding!
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 2048)
				n, _ := c.Read(buf)
				req := string(buf[:n])
				switch {
				case strings.Contains(req, "GET /c4 "):
					_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nhi\r\nffffffffffffffff\r\nxxxx\r\n0\r\n\r\n"))
				case strings.Contains(req, "GET /m1 "):
					_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 1000\r\nConnection: close\r\n\r\nshort7!"))
				case strings.Contains(req, "GET /m2 "):
					_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nX-Note: transfer-encoding: chunked\r\nContent-Length: 9\r\nConnection: close\r\n\r\nPLAIN_OK!"))
				}
			}(conn)
		}
	}()

	base := "http://" + ln.Addr().String()
	src := `fn main() needs net("127.0.0.1") needs console {
    match net.get("` + base + `/c4") {
        Ok(v) => console.println("C4_FAIL:" + v)
        Err(e) => console.println("C4_BLOCKED:" + e)
    }
    match net.get("` + base + `/m1") {
        Ok(v) => console.println("M1_FAIL:" + v)
        Err(e) => console.println("M1_BLOCKED:" + e)
    }
    match net.get("` + base + `/m2") {
        Ok(v) => console.println("M2_OK:" + v)
        Err(e) => console.println("M2_FAIL:" + e)
    }
}
`
	out, code := compileAndRun(t, src, nil)
	if code != 0 {
		t.Fatalf("C4/M1/M2 test failed (possible ASan crash!): code=%d out:\n%s", code, out)
	}
	for _, want := range []string{
		"C4_BLOCKED:network error: malformed chunked HTTP body",
		"M1_BLOCKED:network error: truncated HTTP response",
		"M2_OK:PLAIN_OK!",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected %q in output, got:\n%s", want, out)
		}
	}
}

func TestE2EH1LeftToRightH2TrigraphsMinIntH3CoreTypesH5NulBytes(t *testing.T) {
	// Write a binary file with an embedded NUL byte to test H5 fs.read rejection
	tmpDir := t.TempDir()
	binFile := filepath.Join(tmpDir, "bin.dat")
	if err := os.WriteFile(binFile, []byte{'a', 'b', 0, 'c', 'd'}, 0644); err != nil {
		t.Fatal(err)
	}

	src := `// H3: Forward-referenced struct (Outer declared BEFORE Inner)
struct Outer {
    inner: Inner
}

struct Inner {
    n: List<Int>
}

fn p(s: String) -> String needs console {
    console.println(s)
    return s
}

fn join3(a: String, b: String, c: String) -> String {
    return a + b + c
}

fn maybe_inner(ok: Bool) -> Option<Inner> {
    if ok {
        return Some(Inner { n: [7] })
    }
    return None
}

fn calc_float() -> Result<Float, String> {
    return Ok(2.5)
}

fn main() needs console needs fs.read("` + tmpDir + `") {
    // H1: Strict left-to-right operand and argument evaluation
    console.println(p("A") + p("B"))
    console.println(join3(p("1"), p("2"), p("3")))

    // H2: C11 trigraph ??/ must NOT be converted to backslash; INT64_MIN compiles cleanly
    let tri = "??/"
    console.println("TRI:" + tri)
    let min_i = -9223372036854775808
    if min_i < 0 {
        console.println("MIN_OK")
    }

    // H3: Option<Struct>, Result<Float, String>, List<List<Int>>, b[0].n[0] = 5, inner-block let x = x + 1
    match maybe_inner(true) {
        Some(in_s) => console.print_int(in_s.n[0])
        None => console.print_int(0)
    }
    match calc_float() {
        Ok(f) => {
            if f > 2.4 && f < 2.6 {
                console.println("RES_FLOAT_OK")
            }
        }
        Err(e) => console.println("ERR:" + e)
    }

    let mut grid: List<List<Int>> = [[1, 2], [3, 4]]
    grid[1][0] = 99
    console.print_int(grid[1][0])

    let mut b = [Inner { n: [10, 20] }]
    b[0].n[0] = 5
    console.print_int(b[0].n[0])

    let o = Outer { inner: Inner { n: [42] } }
    console.print_int(o.inner.n[0])

    let x = 10
    if true {
        let x = x + 1
        console.print_int(x)
    }
    console.print_int(x)

    // H5: fs.read on file with NUL byte must return Err (no silent truncation!)
    match fs.read("` + binFile + `") {
        Ok(v) => console.println("TRUNCATED:" + v)
        Err(e) => console.println("NUL_REJECTED")
    }
}
`
	out, code := compileAndRun(t, src, nil)
	if code != 0 {
		t.Fatalf("H1/H2/H3/H5 test failed: code=%d out:\n%s", code, out)
	}
	want := strings.Join([]string{
		"A", "B", "AB",
		"1", "2", "3", "123",
		"TRI:??/",
		"MIN_OK",
		"7",
		"RES_FLOAT_OK",
		"99",
		"5",
		"42",
		"11",
		"10",
		"NUL_REJECTED",
	}, "\n") + "\n"
	if out != want {
		t.Errorf("got:\n%q\nwant:\n%q", out, want)
	}
}

func TestE2EM3ToM9IPv6SingleFileDirProcAndRecursion(t *testing.T) {
	tmpDir := t.TempDir()
	singleFile := filepath.Join(tmpDir, "only.txt")
	if err := os.WriteFile(singleFile, []byte("SINGLE_OK"), 0644); err != nil {
		t.Fatal(err)
	}
	subDir := filepath.Join(tmpDir, "adir")
	if err := os.MkdirAll(subDir, 0755); err != nil {
		t.Fatal(err)
	}

	// 1. M4 (single-file scope), M6 (reading directory -> clean Err), M8 (/proc/self/environ blocked even with wildcard)
	fsSrc := `fn read_single() -> Result<String, String> needs fs.read("` + singleFile + `") {
    return fs.read("` + singleFile + `")
}

fn read_dir_and_proc() needs fs.read(*) needs console {
    match fs.read("` + subDir + `") {
        Ok(v) => console.println("DIR_FAIL:" + v)
        Err(e) => console.println("DIR_BLOCKED:" + e)
    }
    match fs.read("/proc/self/environ") {
        Ok(v) => console.println("PROC_LEAK:" + v)
        Err(e) => console.println("PROC_BLOCKED:" + e)
    }
}

fn main() needs fs.read(*) needs console {
    match read_single() {
        Ok(v) => console.println("SINGLE:" + v)
        Err(e) => console.println("SINGLE_ERR:" + e)
    }
    read_dir_and_proc()
}
`
	out, code := compileAndRun(t, fsSrc, nil)
	if code != 0 {
		t.Fatalf("M4/M6/M8 test failed: code=%d out:\n%s", code, out)
	}
	for _, want := range []string{
		"SINGLE:SINGLE_OK",
		"DIR_BLOCKED:",
		"PROC_BLOCKED:SECURITY VIOLATION",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected %q in output, got:\n%s", want, out)
		}
	}

	// 2. M9: Infinite recursion traps cleanly with exit 106 (no stack overflow crash)
	recSrc := `fn inf(n: Int) -> Int {
    return inf(n + 1)
}
fn main() needs console {
    console.print_int(inf(0))
}
`
	outRec, codeRec := compileAndRun(t, recSrc, nil)
	if codeRec != 106 || !strings.Contains(outRec, "maximum recursion depth") {
		t.Fatalf("M9 recursion guard failed: code=%d out=%q", codeRec, outRec)
	}

	// 3. M3: IPv6 URL parsing (http://[::1]:8099/) must NOT fail with "invalid port"
	if ln6, err := net.Listen("tcp6", "[::1]:0"); err == nil {
		defer ln6.Close()
		go func() {
			conn, err := ln6.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			buf := make([]byte, 1024)
			_, _ = conn.Read(buf)
			_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nIPV6_OK"))
		}()
		ipv6URL := "http://" + ln6.Addr().String() + "/test"
		v6Src := `fn main() needs net("::1") needs console {
    match net.get("` + ipv6URL + `") {
        Ok(v) => console.println(v)
        Err(e) => console.println("V6_ERR:" + e)
    }
}
`
		out6, code6 := compileAndRun(t, v6Src, nil)
		if code6 != 0 || strings.TrimSpace(out6) != "IPV6_OK" {
			t.Fatalf("M3 IPv6 test failed: code=%d out=%q", code6, out6)
		}
	}
}

func TestE2EM7FIFODoesNotHangAndH1BuiltinArgOrder(t *testing.T) {
	tmpDir := t.TempDir()
	fifoPath := filepath.Join(tmpDir, "pipe.fifo")
	if err := exec.Command("mkfifo", fifoPath).Run(); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}

	src := `fn p(s: String) -> String needs console {
    console.println(s)
    return s
}

fn main() needs console needs fs.read("` + tmpDir + `") {
    // H1 on multi-arg built-in: str.contains(p("FIRST"), p("SECOND")) must print FIRST then SECOND
    let _ = str.contains(p("FIRST"), p("SECOND"))

    // M7: reading a FIFO must return Err immediately without hanging!
    match fs.read("` + fifoPath + `") {
        Ok(v) => console.println("FIFO_FAIL")
        Err(e) => console.println("FIFO_REJECTED")
    }
}
`
	out, code := compileAndRun(t, src, nil)
	if code != 0 || out != "FIRST\nSECOND\nFIFO_REJECTED\n" {
		t.Fatalf("M7/H1-builtin test failed: code=%d out=%q", code, out)
	}
}

func TestE2ERound2ShortCircuitDeepNestedListAndResultStruct(t *testing.T) {
	src := `struct Box {
    items: List<Int>
}

fn make_box(ok: Bool) -> Result<Box, String> {
    if ok {
        return Ok(Box { items: [7, 8] })
    }
    return Err("failed")
}

fn boom() -> Bool needs console {
    console.println("SHOULD_NOT_RUN")
    return true
}

fn main() needs console {
    // 1. True short-circuiting for && and || (bounds, div-by-zero, side effects)
    let zero = 0
    if zero != 0 && (10 / zero) > 1 {
        console.println("BAD_DIV")
    } else {
        console.println("DIV_GUARD_OK")
    }

    let xs = [1, 2, 3]
    let idx = 3
    if idx < xs.len() && xs[idx] == 99 {
        console.println("BAD_BOUNDS")
    } else {
        console.println("BOUNDS_GUARD_OK")
    }

    if false && boom() {
        console.println("BAD_AND")
    }
    if true || boom() {
        console.println("OR_GUARD_OK")
    }

    // 2. Deep copy of List<List<Int>> and List<Struct>
    let grid: List<List<Int>> = [[1, 2], [3, 4]]
    let mut gcopy = grid
    gcopy[0][0] = 999
    console.print_int(grid[0][0])
    console.print_int(gcopy[0][0])

    let boxes = [Box { items: [10, 20] }]
    let mut bcopy = boxes
    bcopy[0].items[0] = 888
    console.print_int(boxes[0].items[0])
    console.print_int(bcopy[0].items[0])

    // 3. Result<Struct, String> & List<List<Float>>
    match make_box(true) {
        Ok(b) => console.print_int(b.items[1])
        Err(e) => console.println("ERR:" + e)
    }

    let mat: List<List<Float>> = [[1.5, 2.5]]
    let mut mcopy = mat
    mcopy[0][0] = 9.5
    if mat[0][0] > 1.4 && mat[0][0] < 1.6 && mcopy[0][0] > 9.4 {
        console.println("LIST_FLOAT_DEEP_OK")
    }
}
`
	out, code := compileAndRun(t, src, nil)
	if code != 0 {
		t.Fatalf("Round 2 test failed: code=%d out:\n%s", code, out)
	}
	want := strings.Join([]string{
		"DIV_GUARD_OK",
		"BOUNDS_GUARD_OK",
		"OR_GUARD_OK",
		"1",
		"999",
		"10",
		"888",
		"8",
		"LIST_FLOAT_DEEP_OK",
	}, "\n") + "\n"
	if out != want {
		t.Errorf("got:\n%q\nwant:\n%q", out, want)
	}
}

func TestRound3CopyLeaksClosedAndLValueAssign(t *testing.T) {
	// 1. Copy leaks closed: putting an immutable List/Map/Struct into a List literal, Struct literal,
	// .push(), or Option/Enum wrapper must deep-clone so mutating the container NEVER mutates the original.
	copySrc := `struct Box {
    items: List<Int>
}

struct Item {
    n: Int
}

struct Outer {
    inner: Item
}

enum Wrap {
    Items(List<Int>),
    Empty
}

fn main() needs console {
    let a = [1, 2]

    // Leak 1: List inside List literal
    let mut outer = [a]
    outer[0][0] = 99

    // Leak 2: List inside Struct literal
    let mut b = Box { items: a }
    b.items[0] = 88

    // Leak 3: List pushed via .push()
    outer.push(a)
    outer[1][0] = 77

    // Leak 4: List inside Enum payload
    let mut mut_a = [10, 20]
    let w = Wrap.Items(mut_a)
    mut_a[0] = 555

    console.print_int(a[0])
    console.print_int(outer[0][0])
    console.print_int(b.items[0])
    console.print_int(outer[1][0])
    match w {
        Items(xs) => console.print_int(xs[0])
        Empty => console.print_int(-1)
    }

    // 2. Lvalue compound assignment on indexed struct fields: l[0].n += 1, l[0].inner.n += 5
    let mut items = [Item { n: 10 }, Item { n: 20 }]
    items[0].n += 5
    items[1].n *= 3
    items[0].n = items[0].n + 1
    console.print_int(items[0].n)
    console.print_int(items[1].n)

    let mut nested = [Outer { inner: Item { n: 100 } }]
    nested[0].inner.n -= 42
    console.print_int(nested[0].inner.n)
}
`
	out, code := compileAndRun(t, copySrc, nil)
	want := "1\n99\n88\n77\n10\n16\n60\n58\n"
	if code != 0 || out != want {
		t.Fatalf("Round 3 copy-leak / lvalue test failed: code=%d\ngot:\n%s\nwant:\n%s", code, out, want)
	}
}

func TestRound3HTTPNulByteAndSlowLorisTimeout(t *testing.T) {
	// 1. Raw HTTP server returning embedded NUL byte in normal body
	lnNul, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnNul.Close()
	go func() {
		conn, err := lnNul.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 1024)
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab\x00cd"))
	}()

	// 2. Raw HTTP server returning embedded NUL byte in chunked body
	lnChunkNul, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnChunkNul.Close()
	go func() {
		conn, err := lnChunkNul.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 1024)
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab\x00cd\r\n0\r\n\r\n"))
	}()

	// 3. Slow-loris server dripping 1 byte every 250ms (would bypass per-read SO_RCVTIMEO without total deadline)
	lnSlow, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnSlow.Close()
	go func() {
		conn, err := lnSlow.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 1024)
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"))
		for i := 0; i < 20; i++ {
			time.Sleep(250 * time.Millisecond)
			if _, err := conn.Write([]byte("x")); err != nil {
				return
			}
		}
	}()

	src := `fn main()
    needs net("127.0.0.1")
    needs console
{
    match net.get("http://` + lnNul.Addr().String() + `/") {
        Ok(v) => console.println("NUL_LEAK:" + v)
        Err(e) => console.println("NUL_ERR:" + e)
    }
    match net.get("http://` + lnChunkNul.Addr().String() + `/") {
        Ok(v) => console.println("CHUNK_NUL_LEAK:" + v)
        Err(e) => console.println("CHUNK_NUL_ERR:" + e)
    }
    match net.get("http://` + lnSlow.Addr().String() + `/") {
        Ok(v) => console.println("SLOW_OK:" + v)
        Err(e) => console.println("SLOW_ERR:" + e)
    }
}
`
	start := time.Now()
	out, code := compileAndRun(t, src, []string{"KOVA_NET_TIMEOUT_SEC=1"})
	elapsed := time.Since(start)
	if code != 0 {
		t.Fatalf("HTTP Round 3 test failed: code=%d out=%s", code, out)
	}
	if !strings.Contains(out, "NUL_ERR:network error: response body contains NUL byte") {
		t.Errorf("expected NUL byte rejection for normal response, got:\n%s", out)
	}
	if !strings.Contains(out, "CHUNK_NUL_ERR:network error: response body contains NUL byte") {
		t.Errorf("expected NUL byte rejection for chunked response, got:\n%s", out)
	}
	if !strings.Contains(out, "SLOW_ERR:network error: total request timeout exceeded") {
		t.Errorf("expected slow-loris total timeout error, got:\n%s", out)
	}
	if elapsed > 10*time.Second {
		t.Errorf("slow-loris timeout took too long: %v", elapsed)
	}
}

func TestRound3MutParamAliasingClosed(t *testing.T) {
	// Passing the same list as both a non-mut param and a mut param must NOT alias
	src := `fn mutate_and_read(x: List<Int>, mut y: List<Int>) -> Int {
    y[0] = 999
    return x[0]
}

fn main() needs console {
    let mut a = [42, 7]
    let seen = mutate_and_read(a, a)
    console.print_int(seen)
    console.print_int(a[0])
}
`
	out, code := compileAndRun(t, src, nil)
	if code != 0 || out != "42\n999\n" {
		t.Fatalf("mut-param aliasing test failed: code=%d out=%q (want 42\\n999\\n)", code, out)
	}
}

func TestSelfRedTeamMixedCaseURLScheme(t *testing.T) {
	// The verifier normalizes scheme case, so the runtime must accept the same URLs (no checker/runtime mismatch)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("pong"))
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	src := `fn main()
    needs net("127.0.0.1")
    needs console
{
    match net.get("Http://` + addr + `/") {
        Ok(v) => console.println("A:" + v)
        Err(e) => console.println("A_ERR:" + e)
    }
    match net.get("hTTp://` + addr + `/") {
        Ok(v) => console.println("B:" + v)
        Err(e) => console.println("B_ERR:" + e)
    }
}
`
	out, code := compileAndRun(t, src, nil)
	if code != 0 || !strings.Contains(out, "A:pong") || !strings.Contains(out, "B:pong") {
		t.Fatalf("mixed-case scheme handling wrong: code=%d out=%q", code, out)
	}
}
