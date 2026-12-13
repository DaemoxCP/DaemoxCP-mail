import com.sun.source.tree.BinaryTree;
import com.sun.source.tree.ClassTree;
import com.sun.source.tree.CompilationUnitTree;
import com.sun.source.tree.ConditionalExpressionTree;
import com.sun.source.tree.ExpressionTree;
import com.sun.source.tree.IdentifierTree;
import com.sun.source.tree.LiteralTree;
import com.sun.source.tree.MemberSelectTree;
import com.sun.source.tree.MethodInvocationTree;
import com.sun.source.tree.MethodTree;
import com.sun.source.tree.ParenthesizedTree;
import com.sun.source.tree.Tree;
import com.sun.source.tree.VariableTree;
import com.sun.source.util.JavacTask;
import com.sun.source.util.SourcePositions;
import com.sun.source.util.TreePath;
import com.sun.source.util.TreePathScanner;
import com.sun.source.util.Trees;

import javax.lang.model.element.Element;
import javax.lang.model.element.ExecutableElement;
import javax.lang.model.type.TypeMirror;
import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Stream;

/**
 * The text blocks of a class out into resource files, with the compiler (CLASS-SPLIT.md, DaemoxCP Mail's stage 3,
 * 13/12/2026: the pages out of PanelContent).
 *
 * <p>What goes out:
 * <ul>
 *   <li>a <b>chain</b>, a string joined with {@code +} that holds a text block (a string literal written with three
 *       quotes): its text blocks and plain string literals, in their order, become one file; each other part (a call,
 *       a variable, a field) stays in Java and the file holds {@code {{part:name}}} in its place. In the class the
 *       chain becomes {@code fill("pages/x.html", "name", value, ...)}, the values in the order of the chain;</li>
 *   <li>a <b>text block alone</b> (returned, given to a method, the receiver of formatted or replace): its value
 *       becomes a file, and in the class {@code resource("pages/x.html")}.</li>
 * </ul>
 * A file holds the strings' values, as the compiler makes them (the incidental indentation taken off, the escapes
 * turned into what they mean), so what the program builds is the same string read from the jar. A part that is not a
 * String (an int, a char) goes as {@code String.valueOf(...)}, which is what {@code +} does with it.
 *
 * <p>The file's name: the member that holds it (a method without "get" in front, or a field), and the local variable
 * it is given to if any, in lower case with dashes, without the words "html" and "js" (the extension says it); then
 * "-2", "-3"... for the next ones of the same name. The extension: ".html" for a page's markup; else ".css" or ".js"
 * when the method parameter it is given to, or else the variable or the member, is named for styles or scripts;
 * ".html" otherwise. A name that is already a file of the folder stops the tool.
 *
 * <pre>
 *   java tools/JavaTexts.java out   &lt;classpath&gt; &lt;spec&gt;
 *   java tools/JavaTexts.java check &lt;classpath&gt; &lt;spec&gt; &lt;the project's root before&gt;
 * </pre>
 * The spec: "class &lt;qualified name&gt;", "folder &lt;under src/main/resources&gt;", "loader &lt;the class's method
 * that reads a resource by its path&gt;", "filler &lt;the class's method that fills a file's parts&gt;", "stage
 * &lt;CLASS-SPLIT.md's stage&gt;".
 *
 * <p>The check, on the result against the project before, made apart from how the tool writes: it compiles; the class
 * is the text before with each chain and text block replaced by a call to a new file, and nothing else; for each
 * call, the file split at its {{part:...}} gives exactly the chain's strings in order, the names are the call's names
 * in order, and each value is the part of the chain it stands for, character for character (String.valueOf around a
 * part that is not a String), with the calls inside it checked the same way; every other source file and the folder's
 * files of before the same; no new file that no call names; no text block left in the class.
 */
public class JavaTexts {

    record Spec(String cls, String folder, String loader, String filler, String stage) { }

    static final String PART = "{{part:";

    static Spec spec(Path p) throws IOException {
        Map<String, String> m = new HashMap<>();
        List<String> keys = List.of("class", "folder", "loader", "filler", "stage");
        for (String l : Files.readAllLines(p)) {
            l = l.strip();
            if (l.isEmpty() || l.startsWith("#")) continue;
            String[] kv = l.split("\\s+", 2);
            if (kv.length != 2 || !keys.contains(kv[0]) || m.put(kv[0], kv[1].strip()) != null) throw new IllegalArgumentException("spec: " + l);
        }
        for (String k : keys) if (!m.containsKey(k)) throw new IllegalArgumentException("spec: no " + k);
        if (!m.get("folder").matches("[a-z0-9-]+(/[a-z0-9-]+)*")) throw new IllegalArgumentException("spec: a folder in lower case: " + m.get("folder"));
        return new Spec(m.get("class"), m.get("folder"), m.get("loader"), m.get("filler"), m.get("stage"));
    }

    // ------------------------------------------------------------------ the compiler

    static class Analysis {
        Path root;
        Trees trees;
        SourcePositions sp;
        final Map<String, String> sources = new TreeMap<>();
        CompilationUnitTree unit;
        ClassTree cls;
        String file;
        String src;
        int start(Tree t) { return (int) sp.getStartPosition(unit, t); }
        int end(Tree t) { return (int) sp.getEndPosition(unit, t); }
        String text(Tree t) { return src.substring(start(t), end(t)); }
        int line(int pos) { return (int) src.substring(0, pos).chars().filter(c -> c == '\n').count() + 1; }
    }

    static List<Path> sourceFiles(Path root) throws IOException {
        List<Path> files = new ArrayList<>();
        for (String dir : List.of("src/main/java", "tests")) {
            Path d = root.resolve(dir);
            if (!Files.isDirectory(d)) continue;
            Path planted = root.resolve("tests/planted");
            try (Stream<Path> s = Files.walk(d)) {
                s.filter(p -> p.toString().endsWith(".java") && !p.startsWith(planted)).sorted().forEach(files::add);
            }
        }
        return files;
    }

    static Analysis analyze(Path root, String classpath, String cls) throws IOException {
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
        StandardJavaFileManager fm = compiler.getStandardFileManager(diagnostics, null, StandardCharsets.UTF_8);
        List<String> options = List.of("-proc:none", "-nowarn", "-Xlint:none", "--release", "25", "-encoding", "UTF-8", "-cp", classpath);
        JavacTask task = (JavacTask) compiler.getTask(null, fm, diagnostics, options, null, fm.getJavaFileObjectsFromPaths(sourceFiles(root)));
        Iterable<? extends CompilationUnitTree> parsed = task.parse();
        task.analyze();
        List<String> errors = new ArrayList<>();
        for (Diagnostic<? extends JavaFileObject> d : diagnostics.getDiagnostics())
            if (d.getKind() == Diagnostic.Kind.ERROR) errors.add(d.toString());
        if (!errors.isEmpty()) {
            errors.stream().limit(30).forEach(System.err::println);
            throw new IllegalStateException(errors.size() + " compilation errors in " + root);
        }
        Analysis a = new Analysis();
        a.root = root;
        a.trees = Trees.instance(task);
        a.sp = a.trees.getSourcePositions();
        for (CompilationUnitTree cu : parsed) {
            String file = root.relativize(Path.of(cu.getSourceFile().toUri())).toString();
            a.sources.put(file, cu.getSourceFile().getCharContent(true).toString());
            String pkg = cu.getPackageName() == null ? "" : cu.getPackageName() + ".";
            for (Tree t : cu.getTypeDecls())
                if (t instanceof ClassTree ct && (pkg + ct.getSimpleName()).equals(cls)) {
                    a.unit = cu;
                    a.cls = ct;
                    a.file = file;
                }
        }
        if (a.cls == null) throw new IllegalStateException("no class " + cls + " in " + root);
        a.src = a.sources.get(a.file);
        return a;
    }

    // ------------------------------------------------------------------ what goes out

    /** A part of a chain: a string that goes to the file (value set), or an expression that stays in Java. */
    record Leaf(TreePath path, String value, boolean string) {
        boolean constant() { return value != null; }
    }

    /** A chain (leaves set) or a text block alone; nested: the targets inside its parts, in order. */
    static final class Target {
        TreePath path;
        int start, end;
        List<Leaf> leaves;
        String value;
        final List<Target> nested = new ArrayList<>();
        boolean chain() { return leaves != null; }
    }

    static boolean textBlock(Analysis a, Tree t) {
        return t instanceof LiteralTree l && l.getKind() == Tree.Kind.STRING_LITERAL && a.src.startsWith("\"\"\"", a.start(t));
    }

    static boolean isString(Analysis a, TreePath p) {
        TypeMirror t = a.trees.getTypeMirror(p);
        return t != null && t.toString().equals("java.lang.String");
    }

    static boolean stringPlus(Analysis a, TreePath p) {
        return p != null && p.getLeaf().getKind() == Tree.Kind.PLUS && isString(a, p);
    }

    /** The parts of a chain, left to right: a + b + c is ((a + b) + c), so only the left side is a chain again. */
    static void flatten(Analysis a, TreePath p, List<TreePath> out) {
        if (stringPlus(a, p)) {
            BinaryTree b = (BinaryTree) p.getLeaf();
            flatten(a, new TreePath(p, b.getLeftOperand()), out);
            out.add(new TreePath(p, b.getRightOperand()));
        } else out.add(p);
    }

    static boolean leftOfChain(Analysis a, TreePath p) {
        TreePath up = p.getParentPath();
        return stringPlus(a, up) && ((BinaryTree) up.getLeaf()).getLeftOperand() == p.getLeaf();
    }

    static int textBlocks(Analysis a) {
        int[] n = {0};
        new TreePathScanner<Void, Void>() {
            @Override public Void visitLiteral(LiteralTree node, Void v) {
                if (textBlock(a, node)) n[0]++;
                return null;
            }
        }.scan(new TreePath(new TreePath(a.unit), a.cls), null);
        return n[0];
    }

    /** Every chain with a text block among its parts, and every text block that is no chain's part, nested. */
    static List<Target> targets(Analysis a) {
        List<Target> all = new ArrayList<>();
        new TreePathScanner<Void, Void>() {
            @Override public Void visitBinary(BinaryTree node, Void v) {
                TreePath p = getCurrentPath();
                if (stringPlus(a, p) && !leftOfChain(a, p)) {
                    List<TreePath> parts = new ArrayList<>();
                    flatten(a, p, parts);
                    if (parts.stream().anyMatch(x -> textBlock(a, x.getLeaf()))) {
                        Target t = new Target();
                        t.path = p;
                        t.start = a.start(node);
                        t.end = a.end(node);
                        t.leaves = new ArrayList<>();
                        for (TreePath x : parts) {
                            boolean literal = x.getLeaf() instanceof LiteralTree l && l.getKind() == Tree.Kind.STRING_LITERAL;
                            t.leaves.add(new Leaf(x, literal ? (String) ((LiteralTree) x.getLeaf()).getValue() : null, isString(a, x)));
                        }
                        all.add(t);
                    }
                }
                return super.visitBinary(node, v);
            }
            @Override public Void visitLiteral(LiteralTree node, Void v) {
                TreePath p = getCurrentPath();
                if (textBlock(a, node) && !stringPlus(a, p.getParentPath())) {
                    Target t = new Target();
                    t.path = p;
                    t.start = a.start(node);
                    t.end = a.end(node);
                    t.value = (String) node.getValue();
                    all.add(t);
                }
                return super.visitLiteral(node, v);
            }
        }.scan(new TreePath(new TreePath(a.unit), a.cls), null);
        all.sort((x, y) -> x.start != y.start ? Integer.compare(x.start, y.start) : Integer.compare(y.end, x.end));
        List<Target> top = new ArrayList<>();
        List<Target> open = new ArrayList<>();
        for (Target t : all) {
            while (!open.isEmpty() && open.get(open.size() - 1).end <= t.start) open.remove(open.size() - 1);
            if (open.isEmpty()) top.add(t);
            else open.get(open.size() - 1).nested.add(t);
            open.add(t);
        }
        return top;
    }

    // ------------------------------------------------------------------ names

    static String kebab(String n) {
        if (n.equals(n.toUpperCase())) return n.toLowerCase().replace('_', '-');
        return n.replaceAll("([a-z0-9])([A-Z])", "$1-$2").replaceAll("([A-Z])([A-Z][a-z])", "$1-$2").toLowerCase().replace('_', '-');
    }

    static String withoutGet(String name) {
        return name.startsWith("get") && name.length() > 3 && Character.isUpperCase(name.charAt(3)) ? name.substring(3) : name;
    }

    /** Without the words that say the kind of text: the extension says it. */
    static String withoutKind(String kebab) {
        List<String> words = new ArrayList<>(List.of(kebab.split("-")));
        words.removeIf(w -> w.equals("html") || w.equals("js"));
        return words.isEmpty() ? kebab : String.join("-", words);
    }

    /** The member of the class a path is in: a method or a field written right in the class. */
    static Tree member(Analysis a, TreePath path) {
        for (TreePath x = path; x != null && x.getParentPath() != null; x = x.getParentPath())
            if (x.getParentPath().getLeaf() == a.cls && (x.getLeaf() instanceof MethodTree || x.getLeaf() instanceof VariableTree)) return x.getLeaf();
        throw new IllegalStateException("a text block outside the class's methods and fields, at line " + a.line(a.start(path.getLeaf())));
    }

    static String memberName(Tree m) {
        return m instanceof MethodTree mt ? mt.getName().toString() : ((VariableTree) m).getName().toString();
    }

    /** The local variable a target is given to, if it is one's initializer. */
    static String variable(TreePath p, Tree member) {
        Tree up = p.getParentPath().getLeaf();
        return up instanceof VariableTree v && v != member && v.getInitializer() == p.getLeaf() ? v.getName().toString() : null;
    }

    /** The name of the method parameter a target is given to, if it is an argument. */
    static String parameter(Analysis a, TreePath p) {
        if (!(p.getParentPath().getLeaf() instanceof MethodInvocationTree mi)) return null;
        int i = mi.getArguments().indexOf((ExpressionTree) p.getLeaf());
        if (i < 0) return null;
        Element e = a.trees.getElement(p.getParentPath());
        if (!(e instanceof ExecutableElement ee) || ee.isVarArgs() && i >= ee.getParameters().size() - 1) return null;
        return ee.getParameters().get(i).getSimpleName().toString();
    }

    static boolean markup(String text) {
        if (text.strip().startsWith("<")) return true;
        for (String line : text.split("\n", -1)) {
            String l = line.strip().toLowerCase();
            for (String tag : List.of("<script", "</script", "<style", "</style", "<body", "</body", "<html", "</html", "<head", "</head", "<!doctype"))
                if (l.startsWith(tag)) return true;
        }
        return false;
    }

    static String kind(String name) {
        if (name == null) return null;
        String n = name.toLowerCase();
        if (n.contains("style") || n.contains("css")) return ".css";
        if (n.contains("script") || n.endsWith("js") || n.contains("jspart") || n.contains("jstz")) return ".js";
        return null;
    }

    static String extension(Analysis a, Target t, String text) {
        if (markup(text)) return ".html";
        Tree member = member(a, t.path);
        for (String name : Arrays.asList(parameter(a, t.path), variable(t.path, member), memberName(member))) {
            String k = kind(name);
            if (k != null) return k;
        }
        return ".html";
    }

    /** A part's name in its file: what the part is (a call, a variable, a field), in lower case with dashes. */
    static String partName(Spec spec, Tree leaf) {
        if (leaf instanceof MethodInvocationTree mi) {
            if (mi.getMethodSelect() instanceof IdentifierTree id && id.getName().contentEquals(spec.loader()) && mi.getArguments().size() == 1
                    && mi.getArguments().get(0) instanceof LiteralTree l && l.getValue() instanceof String path) {
                String f = path.substring(path.lastIndexOf('/') + 1);
                return kebab(f.contains(".") ? f.substring(0, f.lastIndexOf('.')) : f).replace('.', '-');
            }
            String m = mi.getMethodSelect() instanceof MemberSelectTree ms ? ms.getIdentifier().toString() : ((IdentifierTree) mi.getMethodSelect()).getName().toString();
            return kebab(withoutGet(m));
        }
        if (leaf instanceof IdentifierTree id) return kebab(id.getName().toString());
        if (leaf instanceof MemberSelectTree ms) {
            // a constant says little alone (CSS, ACTIONS): with its class in front
            String field = ms.getIdentifier().toString();
            String owner = ms.getExpression() instanceof MemberSelectTree o ? o.getIdentifier().toString()
                    : ms.getExpression() instanceof IdentifierTree o ? o.getName().toString() : null;
            return field.equals(field.toUpperCase()) && owner != null ? kebab(owner) + "-" + kebab(field) : kebab(field);
        }
        if (leaf instanceof ParenthesizedTree p) return partName(spec, p.getExpression());
        if (leaf instanceof ConditionalExpressionTree c) return partName(spec, c.getTrueExpression());
        return "value";
    }

    // ------------------------------------------------------------------ out

    static final class Writer {
        final Analysis a;
        final Spec spec;
        final Map<String, String> files = new TreeMap<>();
        final Map<String, Integer> used = new HashMap<>();
        final Set<String> existing;
        Writer(Analysis a, Spec spec, Set<String> existing) { this.a = a; this.spec = spec; this.existing = existing; }

        String name(Target t, String text) {
            Tree member = member(a, t.path);
            String var = variable(t.path, member);
            String base = withoutKind(kebab(withoutGet(memberName(member))) + (var == null ? "" : "-" + kebab(var)));
            String ext = extension(a, t, text);
            int n = used.merge(base + ext, 1, Integer::sum);
            String f = base + (n == 1 ? "" : "-" + n) + ext;
            if (existing.contains(f)) throw new IllegalStateException("a file of " + spec.folder() + " already named " + f);
            return f;
        }

        /** The source of [from, to) with the targets inside it replaced by their calls. */
        String rewrite(int from, int to, List<Target> inside, String indent) {
            StringBuilder out = new StringBuilder();
            int at = from;
            for (Target n : inside) {
                if (n.start < from || n.end > to) continue;
                out.append(a.src, at, n.start).append(call(n, indent));
                at = n.end;
            }
            return out.append(a.src, at, to).toString();
        }

        String indentOf(int pos) {
            int line = a.src.lastIndexOf('\n', pos - 1) + 1;
            int i = line;
            while (i < a.src.length() && a.src.charAt(i) == ' ') i++;
            return a.src.substring(line, i);
        }

        String call(Target t, String indent) {
            String quoted = "\"" + spec.folder() + "/";
            if (!t.chain()) {
                if (t.value.contains(PART)) throw new IllegalStateException("a text block holds " + PART + " at line " + a.line(t.start));
                String f = name(t, t.value);
                files.put(f, t.value);
                return spec.loader() + "(" + quoted + f + "\")";
            }
            // the file first, so that the chain takes its name before the texts inside its parts
            StringBuilder text = new StringBuilder();
            List<String> names = new ArrayList<>();
            Map<String, Integer> seen = new HashMap<>();
            for (Leaf l : t.leaves) {
                if (l.constant()) {
                    if (l.value().contains(PART)) throw new IllegalStateException("a string holds " + PART + " at line " + a.line(a.start(l.path().getLeaf())));
                    text.append(l.value());
                    continue;
                }
                String base = partName(spec, l.path().getLeaf());
                int n = seen.merge(base, 1, Integer::sum);
                String name = base + (n == 1 ? "" : "-" + n);
                names.add(name);
                text.append(PART).append(name).append("}}");
            }
            String f = name(t, text.toString());
            files.put(f, text.toString());
            if (names.isEmpty()) return spec.loader() + "(" + quoted + f + "\")";
            String inner = indent + "        ";
            List<String> args = new ArrayList<>();
            int k = 0;
            for (Leaf l : t.leaves) {
                if (l.constant()) continue;
                String value = rewrite(a.start(l.path().getLeaf()), a.end(l.path().getLeaf()), t.nested, inner);
                args.add("\"" + names.get(k++) + "\", " + (l.string() ? value : "String.valueOf(" + value + ")"));
            }
            String one = spec.filler() + "(" + quoted + f + "\", " + String.join(", ", args) + ")";
            if (!one.contains("\n") && one.length() <= 80) return one;
            return spec.filler() + "(" + quoted + f + "\",\n" + inner + String.join(",\n" + inner, args) + ")";
        }
    }

    static Map<String, byte[]> folderFiles(Path root, Spec spec) throws IOException {
        Map<String, byte[]> m = new TreeMap<>();
        Path d = root.resolve("src/main/resources").resolve(spec.folder());
        if (!Files.isDirectory(d)) return m;
        try (Stream<Path> s = Files.list(d)) {
            for (Path p : s.sorted().toList()) if (Files.isRegularFile(p)) m.put(p.getFileName().toString(), Files.readAllBytes(p));
        }
        return m;
    }

    static int out(String cp, Spec spec) throws IOException {
        Path root = Path.of("").toAbsolutePath();
        Analysis a = analyze(root, cp, spec.cls());
        List<Target> top = targets(a);
        Writer w = new Writer(a, spec, folderFiles(root, spec).keySet());
        StringBuilder src = new StringBuilder();
        int at = 0;
        for (Target t : top) {
            src.append(a.src, at, t.start).append(w.call(t, w.indentOf(t.start)));
            at = t.end;
        }
        src.append(a.src.substring(at));
        Path folder = root.resolve("src/main/resources").resolve(spec.folder());
        Files.createDirectories(folder);
        for (Map.Entry<String, String> e : w.files.entrySet()) Files.writeString(folder.resolve(e.getKey()), e.getValue(), StandardCharsets.UTF_8);
        Files.writeString(root.resolve(a.file), src.toString(), StandardCharsets.UTF_8);
        Map<String, Integer> byExt = new TreeMap<>();
        for (String f : w.files.keySet()) byExt.merge(f.substring(f.lastIndexOf('.')), 1, Integer::sum);
        System.out.println(spec.cls() + ": " + textBlocks(a) + " text blocks in " + w.files.size() + " files out to " + spec.folder() + "/ "
                + byExt + "; " + a.src.lines().count() + " lines before, " + src.toString().lines().count() + " after");
        for (Map.Entry<String, String> e : w.files.entrySet())
            System.out.println("  " + e.getKey() + " " + e.getValue().lines().count() + " lines, " + (e.getValue().split("\\{\\{part:", -1).length - 1) + " parts");
        return 0;
    }

    // ------------------------------------------------------------------ check

    static int failed = 0;
    static final List<String> problems = new ArrayList<>();
    static final Set<String> named = new HashSet<>();
    static int pairs = 0;

    static void ok(String what, boolean good, String detail) {
        System.out.println((good ? "  OK     " : "  FAILED ") + what);
        if (!good) {
            failed++;
            if (detail != null) System.out.println("           " + detail);
        }
    }

    /** A call to the loader or the filler naming a file that is new. */
    static boolean newCall(Spec spec, Map<String, byte[]> before, Tree t) {
        if (!(t instanceof MethodInvocationTree mi) || !(mi.getMethodSelect() instanceof IdentifierTree id)) return false;
        if (!id.getName().contentEquals(spec.loader()) && !id.getName().contentEquals(spec.filler())) return false;
        if (mi.getArguments().isEmpty() || !(mi.getArguments().get(0) instanceof LiteralTree l) || !(l.getValue() instanceof String path)) return false;
        return path.startsWith(spec.folder() + "/") && !before.containsKey(path.substring(spec.folder().length() + 1));
    }

    /** The new calls inside [from, to) of the class now, outermost only, in order. */
    static List<MethodInvocationTree> callsIn(Analysis now, Spec spec, Map<String, byte[]> before, int from, int to) {
        List<MethodInvocationTree> out = new ArrayList<>();
        new TreePathScanner<Void, Void>() {
            @Override public Void visitMethodInvocation(MethodInvocationTree node, Void v) {
                if (now.start(node) >= from && now.end(node) <= to && newCall(spec, before, node)) {
                    out.add(node);
                    return null;
                }
                return super.visitMethodInvocation(node, v);
            }
        }.scan(new TreePath(new TreePath(now.unit), now.cls), null);
        out.sort((x, y) -> Integer.compare(now.start(x), now.start(y)));
        return out;
    }

    /** The old source of [from, to) with the targets inside it replaced, in order, by the new calls' text. */
    static String replaced(Analysis old, int from, int to, List<Target> inside, Analysis now, List<MethodInvocationTree> calls) {
        StringBuilder out = new StringBuilder();
        int at = from, k = 0;
        for (Target t : inside) {
            if (t.start < from || t.end > to) continue;
            out.append(old.src, at, t.start).append(k < calls.size() ? now.text(calls.get(k)) : "<no call>");
            k++;
            at = t.end;
        }
        return out.append(old.src, at, to).toString();
    }

    /** One target of before against the call that took its place. */
    static void pair(Analysis old, Target t, Analysis now, MethodInvocationTree call, Spec spec, Map<String, byte[]> before, Map<String, byte[]> files) {
        pairs++;
        String where = old.file + ":" + old.line(t.start);
        String path = (String) ((LiteralTree) call.getArguments().get(0)).getValue();
        String f = path.substring(spec.folder().length() + 1);
        if (!named.add(f)) problems.add(where + ": " + f + " named by a second call");
        byte[] bytes = files.get(f);
        if (bytes == null) { problems.add(where + ": " + f + " is not a file"); return; }
        String text = new String(bytes, StandardCharsets.UTF_8);
        String name = ((IdentifierTree) call.getMethodSelect()).getName().toString();
        List<? extends ExpressionTree> args = call.getArguments().subList(1, call.getArguments().size());
        if (!t.chain()) {
            if (!name.equals(spec.loader()) || !args.isEmpty()) problems.add(where + ": a text block alone, not " + spec.loader() + "(file)");
            else if (!text.equals(t.value)) problems.add(where + ": " + f + " is not the text block's value");
            return;
        }
        // the chain's strings between its parts, and the parts
        List<String> segments = new ArrayList<>();
        List<Leaf> parts = new ArrayList<>();
        StringBuilder seg = new StringBuilder();
        for (Leaf l : t.leaves) {
            if (l.constant()) seg.append(l.value());
            else {
                segments.add(seg.toString());
                seg.setLength(0);
                parts.add(l);
            }
        }
        segments.add(seg.toString());
        // the file split at its parts
        List<String> fileSegments = new ArrayList<>();
        List<String> fileNames = new ArrayList<>();
        int at = 0;
        while (true) {
            int p = text.indexOf(PART, at);
            if (p < 0) break;
            int q = text.indexOf("}}", p);
            if (q < 0) { problems.add(where + ": " + f + " has a " + PART + " not closed"); return; }
            fileSegments.add(text.substring(at, p));
            fileNames.add(text.substring(p + PART.length(), q));
            at = q + 2;
        }
        fileSegments.add(text.substring(at));
        if (!fileSegments.equals(segments)) { problems.add(where + ": " + f + "'s text between its parts is not the chain's strings"); return; }
        boolean filler = name.equals(spec.filler());
        if (parts.isEmpty() ? filler || !args.isEmpty() : !filler || args.size() != 2 * parts.size()) {
            problems.add(where + ": " + name + " with " + args.size() + " arguments for " + parts.size() + " parts");
            return;
        }
        for (int i = 0; i < parts.size(); i++) {
            ExpressionTree n = args.get(2 * i), v = args.get(2 * i + 1);
            if (!(n instanceof LiteralTree nl && fileNames.get(i).equals(nl.getValue()))) {
                problems.add(where + ": part " + (i + 1) + " named " + fileNames.get(i) + " in " + f + ", not in the call");
                continue;
            }
            Tree leaf = parts.get(i).path().getLeaf();
            int ls = old.start(leaf), le = old.end(leaf);
            List<MethodInvocationTree> inner = callsIn(now, spec, before, now.start(v), now.end(v));
            List<Target> nested = t.nested.stream().filter(x -> x.start >= ls && x.end <= le).toList();
            String expected = replaced(old, ls, le, nested, now, inner);
            if (!parts.get(i).string()) expected = "String.valueOf(" + expected + ")";
            if (!expected.equals(now.text(v))) problems.add(where + ": part " + fileNames.get(i) + " is not the chain's part");
            if (nested.size() != inner.size()) problems.add(where + ": " + nested.size() + " targets inside part " + fileNames.get(i) + ", " + inner.size() + " calls");
            else for (int k = 0; k < nested.size(); k++) pair(old, nested.get(k), now, inner.get(k), spec, before, files);
        }
    }

    static int check(String cp, Spec spec, Path beforeRoot) throws IOException {
        Path root = Path.of("").toAbsolutePath();
        System.out.println("== The check of " + spec.cls() + "'s texts out to " + spec.folder() + "/ ==");
        Analysis old = analyze(beforeRoot.toAbsolutePath().normalize(), cp, spec.cls());
        Analysis now;
        try {
            now = analyze(root, cp, spec.cls());
            ok("it compiles (src/main/java and tests together)", true, null);
        } catch (IllegalStateException e) {
            ok("it compiles", false, e.getMessage());
            return 1;
        }
        Map<String, byte[]> before = folderFiles(old.root, spec), files = folderFiles(root, spec);
        List<Target> top = targets(old);
        List<MethodInvocationTree> calls = callsIn(now, spec, before, 0, now.src.length());
        ok("as many calls to new files as chains and text blocks before, outermost (" + top.size() + ")", calls.size() == top.size(), calls.size() + " calls");
        String expected = replaced(old, 0, old.src.length(), top, now, calls);
        int line = 0;
        if (!expected.equals(now.src)) {
            int i = 0;
            while (i < Math.min(expected.length(), now.src.length()) && expected.charAt(i) == now.src.charAt(i)) i++;
            line = now.line(i);
        }
        ok(old.file + ": the text before, each chain and text block replaced by its call and nothing else", expected.equals(now.src),
                "first difference at line " + line);
        if (calls.size() == top.size()) for (int k = 0; k < top.size(); k++) pair(old, top.get(k), now, calls.get(k), spec, before, files);
        ok(pairs + " calls (" + textBlocks(old) + " text blocks before): each file the chain's strings, each part the chain's part, in order",
                problems.isEmpty() && pairs > 0, problems.stream().limit(10).toList().toString());
        List<String> other = new ArrayList<>();
        for (Map.Entry<String, String> e : old.sources.entrySet())
            if (!e.getKey().equals(old.file) && !e.getValue().equals(now.sources.get(e.getKey()))) other.add(e.getKey());
        for (String f : now.sources.keySet()) if (!old.sources.containsKey(f)) other.add(f + " (new)");
        ok("the other source files the same (" + (old.sources.size() - 1) + ")", other.isEmpty(), "differ: " + other);
        List<String> changed = new ArrayList<>();
        for (Map.Entry<String, byte[]> e : before.entrySet()) if (!Arrays.equals(e.getValue(), files.get(e.getKey()))) changed.add(e.getKey());
        ok(spec.folder() + "/'s files of before the same (" + before.size() + ")", changed.isEmpty(), "changed: " + changed);
        List<String> unused = new ArrayList<>();
        for (String f : files.keySet()) if (!before.containsKey(f) && !named.contains(f)) unused.add(f);
        ok("no new file that no call names (" + named.size() + " new files)", unused.isEmpty(), "unused: " + unused);
        ok("the names: lower case, dashes, .html .js .css", named.stream().allMatch(f -> f.matches("[a-z0-9]+(-[a-z0-9]+)*\\.(html|js|css)")), String.valueOf(named));
        int left = textBlocks(now);
        ok("no text block left in " + now.file, left == 0, left + " left");
        System.out.println("\n" + (failed == 0 ? "ALL OK" : failed + " CHECKS FAILED"));
        return failed == 0 ? 0 : 1;
    }

    public static void main(String[] args) throws Exception {
        if (!(args.length == 3 && args[0].equals("out") || args.length == 4 && args[0].equals("check"))) {
            System.err.println("usage: java tools/JavaTexts.java out <classpath> <spec> | check <classpath> <spec> <the root before>");
            System.exit(2);
        }
        Spec spec = spec(Path.of(args[2]));
        System.exit(args[0].equals("out") ? out(args[1], spec) : check(args[1], spec, Path.of(args[3])));
    }
}
