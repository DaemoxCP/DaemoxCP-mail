import com.sun.source.doctree.DocCommentTree;
import com.sun.source.doctree.ReferenceTree;
import com.sun.source.tree.AssignmentTree;
import com.sun.source.tree.BlockTree;
import com.sun.source.tree.BreakTree;
import com.sun.source.tree.CaseTree;
import com.sun.source.tree.ClassTree;
import com.sun.source.tree.CompilationUnitTree;
import com.sun.source.tree.CompoundAssignmentTree;
import com.sun.source.tree.ContinueTree;
import com.sun.source.tree.DoWhileLoopTree;
import com.sun.source.tree.EnhancedForLoopTree;
import com.sun.source.tree.ExpressionStatementTree;
import com.sun.source.tree.ExpressionTree;
import com.sun.source.tree.ForLoopTree;
import com.sun.source.tree.IdentifierTree;
import com.sun.source.tree.IfTree;
import com.sun.source.tree.ImportTree;
import com.sun.source.tree.LambdaExpressionTree;
import com.sun.source.tree.LiteralTree;
import com.sun.source.tree.MemberReferenceTree;
import com.sun.source.tree.MemberSelectTree;
import com.sun.source.tree.MethodInvocationTree;
import com.sun.source.tree.MethodTree;
import com.sun.source.tree.NewClassTree;
import com.sun.source.tree.ReturnTree;
import com.sun.source.tree.StatementTree;
import com.sun.source.tree.SwitchTree;
import com.sun.source.tree.ThrowTree;
import com.sun.source.tree.Tree;
import com.sun.source.tree.UnaryTree;
import com.sun.source.tree.VariableTree;
import com.sun.source.tree.WhileLoopTree;
import com.sun.source.util.DocSourcePositions;
import com.sun.source.util.DocTreePath;
import com.sun.source.util.DocTreePathScanner;
import com.sun.source.util.DocTrees;
import com.sun.source.util.JavacTask;
import com.sun.source.util.SourcePositions;
import com.sun.source.util.TreePath;
import com.sun.source.util.TreePathScanner;

import javax.lang.model.element.Element;
import javax.lang.model.element.ElementKind;
import javax.lang.model.element.ExecutableElement;
import javax.lang.model.element.Modifier;
import javax.lang.model.element.PackageElement;
import javax.lang.model.element.TypeElement;
import javax.lang.model.util.Elements;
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
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Stream;

/**
 * Splits a handler that answers many actions from one switch into classes by group of actions, with the compiler, not
 * with the text (CLASS-SPLIT.md, stage 3).
 *
 * Made for DaemoxCP Web, whose CLASS-SPLIT.md the stages and classes named in these comments belong to; DaemoxCP Mail
 * uses it as it is for its own CLASS-SPLIT.md (13/12/2026), whose stage a spec names with its "stage" line.
 *
 * javac analyses all the sources (src/main/java and tests). In the handler's method named in the spec it finds the one
 * switch on the action; each case (the labels of empty cases that fall into it included) becomes a static method of
 * its group, its text copied as it is, changed only where it must be:
 *   - a break that leaves the switch becomes "return answer;" (a break inside a loop or an inner switch stays);
 *   - the method's variables the case uses (the request, the answer...) come from the call at its start: the answer
 *     as the method declared it, the others from a record of the call;
 *   - a case that is one block loses the block's braces, the text moves left to the method's indentation.
 * The handler keeps what is common and a table action -> method; the default case stays where the switch was.
 *
 * The handler's other members go where they are used: one used by the cases of one group only (and by nothing that
 * stays) moves to that group; the others stay in the handler. An instance method used by a group becomes static (the
 * handler has no state of its own: the tool checks it); a member used from another class loses "private" (public
 * across packages). A call to a member that now lives in another class gets that class's name in front.
 *
 * Then the check, on the written sources analysed again, against the sources from before (also alone: "check"): it
 * must compile; the table has exactly the switch's actions, each to the method made from its case; each method's
 * text, without what the tool added and with "return answer;" back to "break;", is its case's text, line by line
 * apart from the indentation; each moved or changed member's text is the same apart from its modifiers and the class
 * names in front of calls; every name in them points to the same declaration as before; the other files are the same.
 *
 * Usage, from the project root, with the built jar as the classpath of the dependencies:
 *   java tools/JavaSplit.java split <classpath> <spec>             the split, then the check
 *   java tools/JavaSplit.java check <classpath> <spec> <old-root>  the check of what is here against old-root
 *
 * The spec (tools/splits/...):
 *   class   <the handler's qualified name>
 *   method  <the method with the switch>
 *   answer  <the method's variable that holds the answer>
 *   call    <simple name of the record carrying the other variables>   (made in the handler's package)
 *   action  <simple name of the functional interface of an action>     (made in the handler's package)
 *   group   <a group's qualified name> <its actions...>
 *   doc     <the group's description, for its Javadoc>                 (after its group line)
 *
 * Mode members (stage 3c), for a handler whose cases are a line or two and whose weight is in its other members:
 *   class   <the handler's qualified name>
 *   mode    members
 *   group   <a group's qualified name> <the handler's members it takes, by name (all of a name's overloads)>
 *   doc     ...
 * No switch changes. The members a group names go to it whoever uses them; the members only they use go along (the
 * same rule as for the cases). Code that stays and uses a moved member names it with its new class; so does another
 * file that used it through the handler (simple in the same package, in full elsewhere), and the check compares that
 * file without the split classes' names in front, every name to the same declaration.
 *
 * Mode owner (DaemoxCP Mail's stage 2, 13/12/2026), mode members for a handler with state (SSLMailServer's handlers):
 *   class   <the handler's qualified name>
 *   mode    owner
 *   owner   <the field of each group that holds the handler>        (as AuthHandlers holds SSLMailServer in "server")
 *   group   <a group's qualified name, in the handler's package> <the handler's methods it takes>
 *   field   <the handler's field that holds the group>              (optional, after its group line: lowerCamel)
 *   doc     ...
 * The groups name methods only: the fields stay, they are the handler's state. A moved instance method stays one, in a
 * group made with the handler ("final G g = new G(this);" before the handler's first instance field, so that an
 * initializer there can already call it; with no instance field, before its first instance member that stays; public
 * where code in another package reaches a moved method through it). In a moved method the handler's own members are
 * reached through the owner field ("server.x"), its "this" is the owner field, another group's method is "server.g2.m";
 * in the handler and in the other files a moved method is reached through the group's field ("g.m", "srv.g.m", "g::m").
 * Refused: "super", "Handler.this", a member the handler inherits reached without a name in front, a variable that
 * would hide the owner field or a group's field. The check compares the texts without those names in front (and the
 * owner field alone as "this"), every name to the same declaration.
 *
 * A static initializer stays in the handler, and what it uses stays with it; a group may not name that (stage 4e). It
 * runs when the handler is first used, which a moved member no longer does: the report says so, and what it
 * registers is checked by hand (stage 4e: MysqlTlsActions' Let's Encrypt watchers went with the class that fills them).
 *
 * A synchronized method is never moved, nor made static (stage 4f, 30/11/2026): it locks the monitor of its class (or
 * of its object), and moved to a group's class it would lock that one instead. Two methods that excluded each other
 * would no longer do so, and the check, which compares the texts without their modifiers, would not see it. The split
 * stops and says to make the lock explicit first:
 *   java tools/JavaSplit.java lock <classpath> <class>
 * gives every static synchronized method of the class its lock in the body, the same monitor by the language's
 * definition (JLS 8.4.3.6): "static synchronized T m() { body }" becomes "static T m() { synchronized (C.class) { body
 * } }", the body moved right by four spaces. Then it checks: it compiles; each such method is static, not synchronized,
 * and holds one statement, synchronized on C.class (the same class); the statement's body is the old body line by line,
 * four spaces further right; the rest of the file is the same; no other file changed. The split that follows moves the
 * method with its "synchronized (C.class)", which names the same class wherever the method goes.
 */
public class JavaSplit {

    // ===================== the spec =====================

    static final class Group {
        final String qualified;
        final List<String> actions = new ArrayList<>();
        String doc = "";
        /** Mode owner: the handler's field that holds this group, made with the handler. */
        String field;
        Group(String q) { qualified = q; }
        String pkg() { return qualified.substring(0, qualified.lastIndexOf('.')); }
        String simple() { return qualified.substring(qualified.lastIndexOf('.') + 1); }
        String file() { return "src/main/java/" + qualified.replace('.', '/') + ".java"; }
    }

    static final class Spec {
        String cls, method, answer, call, action;
        /** "mode members": no switch; each group names the handler's members it takes (CLASS-SPLIT.md, stage 3c). */
        boolean members;
        /**
         * "mode owner" (DaemoxCP Mail's stage 2, 13/12/2026): mode members for a handler with state. The groups take
         * its instance methods and stay instances, each made with the handler, which it holds in this field (as
         * AuthHandlers holds SSLMailServer in "server"); the handler holds each group in the group's field.
         */
        String owner;
        /** The stage of CLASS-SPLIT.md the new files name ("stage 4"); 3, the stage the tool was made for, without one. */
        String stage = "3";
        final List<Group> groups = new ArrayList<>();
        Group groupOf(String label) {
            for (Group g : groups) if (g.actions.contains(label)) return g;
            return null;
        }
    }

    static Spec readSpec(Path file) throws IOException {
        Spec s = new Spec();
        Group last = null;
        for (String raw : Files.readAllLines(file)) {
            String l = raw.strip();
            if (l.isEmpty() || l.startsWith("#")) continue;
            String[] p = l.split("\\s+", 2);
            String rest = p.length > 1 ? p[1].strip() : "";
            switch (p[0]) {
                case "class" -> s.cls = rest;
                case "method" -> s.method = rest;
                case "answer" -> s.answer = rest;
                case "call" -> s.call = rest;
                case "action" -> s.action = rest;
                case "stage" -> {
                    if (!rest.matches("[1-9][a-z]?")) throw new IllegalArgumentException("a stage: a number, maybe a letter: " + l);
                    s.stage = rest;
                }
                case "mode" -> {
                    if (!rest.equals("members") && !rest.equals("owner")) throw new IllegalArgumentException("the modes are members and owner: " + l);
                    s.members = true;
                    if (rest.equals("owner")) s.owner = "";
                }
                case "owner" -> {
                    if (s.owner == null) throw new IllegalArgumentException("owner before mode owner: " + l);
                    if (!rest.matches("[a-z][A-Za-z0-9]*")) throw new IllegalArgumentException("an owner field's name: " + l);
                    s.owner = rest;
                }
                case "field" -> {
                    if (last == null || s.owner == null) throw new IllegalArgumentException("field: after a group, in mode owner: " + l);
                    if (!rest.matches("[a-z][A-Za-z0-9]*")) throw new IllegalArgumentException("a group field's name: " + l);
                    last.field = rest;
                }
                case "group" -> {
                    String[] g = rest.split("\\s+");
                    if (!g[0].matches("[a-z][a-z0-9_.]*\\.[A-Z][A-Za-z0-9]*")) throw new IllegalArgumentException("a group's name: " + l);
                    last = new Group(g[0]);
                    for (int i = 1; i < g.length; i++) {
                        if (s.groupOf(g[i]) != null || last.actions.contains(g[i])) throw new IllegalArgumentException("action listed twice: " + g[i]);
                        last.actions.add(g[i]);
                    }
                    s.groups.add(last);
                }
                case "doc" -> {
                    if (last == null) throw new IllegalArgumentException("doc before any group");
                    last.doc = (last.doc.isEmpty() ? "" : last.doc + " ") + rest;
                }
                default -> throw new IllegalArgumentException("unknown line: " + l);
            }
        }
        if (s.members) {
            if (s.cls == null || s.cls.isEmpty() || s.method != null || s.answer != null || s.call != null || s.action != null)
                throw new IllegalArgumentException("mode members needs class and groups only");
            if (s.owner != null) {
                if (s.owner.isEmpty()) throw new IllegalArgumentException("mode owner needs an owner line");
                Set<String> fields = new HashSet<>();
                for (Group g : s.groups) {
                    if (g.field == null) g.field = Character.toLowerCase(g.simple().charAt(0)) + g.simple().substring(1);
                    if (!fields.add(g.field) || g.field.equals(s.owner)) throw new IllegalArgumentException("a group field named twice: " + g.field);
                }
            }
            return s;
        }
        for (String f : new String[]{s.cls, s.method, s.answer, s.call, s.action})
            if (f == null || f.isEmpty()) throw new IllegalArgumentException("the spec needs class, method, answer, call and action");
        return s;
    }

    // ===================== the analysis =====================

    static final class Analysis {
        Path root;
        JavacTask task;
        DocTrees trees;
        Elements elements;
        SourcePositions sp;
        final List<CompilationUnitTree> units = new ArrayList<>();
        final Map<String, String> sources = new TreeMap<>();
        final Map<String, CompilationUnitTree> unitOf = new HashMap<>();
        String file(CompilationUnitTree cu) { return root.relativize(Path.of(cu.getSourceFile().toUri())).toString(); }
        int start(CompilationUnitTree cu, Tree t) { return (int) sp.getStartPosition(cu, t); }
        int end(CompilationUnitTree cu, Tree t) { return (int) sp.getEndPosition(cu, t); }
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

    static Analysis analyze(Path root, String classpath) throws IOException {
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
        StandardJavaFileManager fm = compiler.getStandardFileManager(diagnostics, null, StandardCharsets.UTF_8);
        // doclint as the build has it (pom.xml): a doc comment that names nothing is an error here too
        List<String> options = List.of("-proc:none", "-nowarn", "-Xlint:none", "-Xdoclint:reference/private", "--release", "25", "-encoding", "UTF-8",
                "-cp", classpath);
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
        a.task = task;
        a.trees = DocTrees.instance(task);
        a.elements = task.getElements();
        a.sp = a.trees.getSourcePositions();
        for (CompilationUnitTree cu : parsed) {
            String file = a.file(cu);
            a.units.add(cu);
            a.sources.put(file, cu.getSourceFile().getCharContent(true).toString());
            a.unitOf.put(file, cu);
        }
        return a;
    }

    /** A declaration by what it is, the same wherever it is written; a local by its name and type only. */
    static String key(Element e, Elements el) {
        if (e == null) return "?";
        return switch (e.getKind()) {
            case PACKAGE -> "P:" + ((PackageElement) e).getQualifiedName();
            case CLASS, INTERFACE, ENUM, RECORD, ANNOTATION_TYPE -> "T:" + el.getBinaryName((TypeElement) e);
            case METHOD, CONSTRUCTOR -> "M:" + owner(e, el) + "#" + e.getSimpleName()
                    + ((ExecutableElement) e).getParameters().stream().map(p -> p.asType().toString()).toList();
            case FIELD, ENUM_CONSTANT, RECORD_COMPONENT -> "F:" + owner(e, el) + "#" + e.getSimpleName();
            case LOCAL_VARIABLE, PARAMETER, EXCEPTION_PARAMETER, RESOURCE_VARIABLE, BINDING_VARIABLE -> "L:" + e.getSimpleName() + ":" + e.asType();
            default -> "O:" + e.getKind() + ":" + e.getSimpleName() + ":" + e.asType();
        };
    }

    static String owner(Element e, Elements el) {
        return e.getEnclosingElement() instanceof TypeElement t ? el.getBinaryName(t).toString() : String.valueOf(e.getEnclosingElement());
    }

    static String camel(String action) {
        StringBuilder b = new StringBuilder();
        for (String part : action.split("_")) if (!part.isEmpty()) b.append(Character.toUpperCase(part.charAt(0))).append(part.substring(1));
        return b.toString();
    }

    // ===================== the plan =====================

    /** A case: its labels, its statements, its text and what it uses. */
    static final class Unit {
        final List<String> labels = new ArrayList<>();
        List<? extends StatementTree> statements;
        boolean isDefault;
        int textStart, textEnd;        // the text that becomes the method's body
        int braceOpen = -1, braceClose = -1;   // a case that is one block: its braces, left out
        String leading = "";           // the comment lines right before its first label
        final List<int[]> breaks = new ArrayList<>();   // the breaks that leave the switch: [start, end)
        final Set<String> uses = new LinkedHashSet<>(); // the method's variables it uses
        final Set<Element> refs = new LinkedHashSet<>(); // the handler's members it uses
        Group group;
        String methodName() {
            StringBuilder b = new StringBuilder("action");
            for (int i = 0; i < labels.size(); i++) b.append(i == 0 ? "" : "Or").append(camel(labels.get(i)));
            return b.toString();
        }
    }

    /** A member of the handler: where it is, where it goes, what it becomes. */
    static final class Member {
        Tree tree;
        Element element;
        String name;
        int regionStart, regionEnd;    // with the comments right before it and its line's end
        final Set<Element> refs = new LinkedHashSet<>();
        final Set<Group> reachedBy = new LinkedHashSet<>();
        boolean stays, makeStatic, external;
        boolean initializer;           // used by a static initializer: stays with it
        final Set<String> externalPkgs = new HashSet<>();   // the packages of the other files that use it
        Group root;                    // mode members: the group that names it
        Group to;                      // null: stays in the handler
        int access;                    // 0 private, 1 package, 2 public (what it needs at least)
    }

    static final class Plan {
        Spec spec;
        TypeElement cls;
        ClassTree classTree;
        CompilationUnitTree cu;
        String file, text, pkg, simple;
        int staticInitializers;        // the handler's static initializers: they stay, and run when it is first used
        MethodTree method;
        SwitchTree sw;
        TreePath switchPath, classPath;
        int switchStart, switchEnd, switchIndent;
        String selector;
        final Map<String, VariableTree> locals = new LinkedHashMap<>();   // the method's variables before the switch
        final List<Unit> units = new ArrayList<>();
        Unit defaultUnit;
        final Map<Element, Member> members = new LinkedHashMap<>();
        final Map<String, String> movedKeys = new HashMap<>();   // old key -> new key
        final Map<String, String> movedTypes = new LinkedHashMap<>();   // a moved type's old names -> new names
        /**
         * A key of before as it must read after: a moved member's, or one that names a moved type. Both at once too: a
         * moved method that takes a moved type (DaemoxCP Mail's stage 1, 13/12/2026: SignedPlans.checkPlanOutcome takes
         * PlanWatch, which moved with it) has its new class in front and the type's new name among its parameters.
         */
        String mapKey(String k) {
            if (movedKeys.containsKey(k)) k = movedKeys.get(k);
            for (Map.Entry<String, String> t : movedTypes.entrySet())
                k = k.replaceAll(java.util.regex.Pattern.quote(t.getKey()) + "(?![A-Za-z0-9_])", java.util.regex.Matcher.quoteReplacement(t.getValue()));
            return k;
        }
        final Set<Element> widen = new LinkedHashSet<>();   // other classes' declarations made public for another package
        final Map<String, List<Edit>> outside = new TreeMap<>();   // mode members: other files' names of moved members
    }

    static Plan plan(Analysis a, Spec spec) {
        Plan p = new Plan();
        p.spec = spec;
        Elements el = a.elements;
        p.cls = el.getTypeElement(spec.cls);
        if (p.cls == null) throw new IllegalStateException("class not found: " + spec.cls);
        TreePath classPath = a.trees.getPath(p.cls);
        p.cu = classPath.getCompilationUnit();
        p.classTree = (ClassTree) classPath.getLeaf();
        p.file = a.file(p.cu);
        p.text = a.sources.get(p.file);
        p.pkg = el.getPackageOf(p.cls).getQualifiedName().toString();
        p.simple = p.cls.getSimpleName().toString();
        for (Group g : spec.groups)
            if (el.getTypeElement(g.qualified) != null) throw new IllegalStateException("already there: " + g.qualified);

        p.classPath = classPath;
        if (!spec.members) {
        // ---- the method and its switch ----
        for (Tree m : p.classTree.getMembers())
            if (m instanceof MethodTree mt && mt.getName().contentEquals(spec.method)) {
                if (p.method != null) throw new IllegalStateException("two methods named " + spec.method);
                p.method = mt;
            }
        if (p.method == null) throw new IllegalStateException("no method " + spec.method);
        TreePath methodPath = new TreePath(classPath, p.method);
        List<TreePath> switches = new ArrayList<>();
        new TreePathScanner<Void, Void>() {
            @Override public Void visitSwitch(SwitchTree node, Void v) { switches.add(getCurrentPath()); return null; }
            @Override public Void visitLambdaExpression(LambdaExpressionTree node, Void v) { return null; }
            @Override public Void visitClass(ClassTree node, Void v) { return null; }
        }.scan(methodPath, null);
        if (switches.size() != 1) throw new IllegalStateException(switches.size() + " switches in " + spec.method + ", one expected");
        TreePath switchPath = switches.get(0);
        p.sw = (SwitchTree) switchPath.getLeaf();
        p.switchPath = switchPath;
        p.classPath = classPath;
        p.switchStart = a.start(p.cu, p.sw);
        p.switchEnd = a.end(p.cu, p.sw);
        p.switchIndent = indentAt(p.text, p.switchStart);
        p.selector = p.text.substring(a.start(p.cu, p.sw.getExpression()), a.end(p.cu, p.sw.getExpression()));
        if (p.selector.startsWith("(") && p.selector.endsWith(")")) p.selector = p.selector.substring(1, p.selector.length() - 1);

        // The method's variables declared before the switch, and its parameters.
        for (VariableTree v : p.method.getParameters()) p.locals.put(v.getName().toString(), v);
        new TreePathScanner<Void, Void>() {
            @Override public Void visitVariable(VariableTree node, Void v) {
                if (a.start(p.cu, node) < p.switchStart) p.locals.put(node.getName().toString(), node);
                return super.visitVariable(node, v);
            }
            @Override public Void visitLambdaExpression(LambdaExpressionTree node, Void v) { return null; }
            @Override public Void visitClass(ClassTree node, Void v) { return null; }
        }.scan(new TreePath(methodPath, p.method.getBody()), null);
        if (!p.locals.containsKey(spec.answer)) throw new IllegalStateException("no variable " + spec.answer + " before the switch");

        // ---- the cases ----
        List<String> pending = new ArrayList<>();
        int prevEnd = p.text.indexOf('{', a.end(p.cu, p.sw.getExpression())) + 1;
        int firstLabelStart = -1;
        for (CaseTree c : p.sw.getCases()) {
            if (c.getCaseKind() != CaseTree.CaseKind.STATEMENT) throw new IllegalStateException("only case ...: cases");
            boolean dflt = c.getExpressions().isEmpty();
            int caseStart = a.start(p.cu, c);
            if (pending.isEmpty() && firstLabelStart < 0) firstLabelStart = caseStart;
            if (!dflt) for (ExpressionTree e : c.getExpressions()) {
                if (!(e instanceof LiteralTree lit) || !(lit.getValue() instanceof String s)) throw new IllegalStateException("a label that is not a string: " + e);
                pending.add(s);
            }
            if (c.getStatements().isEmpty()) {
                if (dflt) throw new IllegalStateException("an empty default");
                continue;
            }
            Unit u = new Unit();
            u.isDefault = dflt;
            if (dflt && !pending.isEmpty()) throw new IllegalStateException("labels falling into default: " + pending);
            u.labels.addAll(pending);
            pending.clear();
            u.statements = c.getStatements();
            // the comments between the previous case's end and this case's first label
            String before = p.text.substring(prevEnd, firstLabelStart);
            int nl = before.indexOf('\n');
            if (nl >= 0 && !before.substring(0, nl).isBlank())
                throw new IllegalStateException("code after the previous case on its line, near " + line(p.text, prevEnd));
            String comments = nl < 0 ? "" : before.substring(nl + 1);
            String stripped = comments.replaceAll("(?s)/\\*.*?\\*/", "").replaceAll("//[^\n]*", "").strip();
            if (!stripped.isEmpty()) throw new IllegalStateException("something other than comments before case " + u.labels + ": " + stripped);
            u.leading = comments.isBlank() ? "" : comments.stripTrailing();
            // the body: after the last label's colon to the end of the last statement (and a comment on its line)
            ExpressionTree lastLabel = dflt ? null : c.getExpressions().get(c.getExpressions().size() - 1);
            int colon = p.text.indexOf(':', dflt ? caseStart : a.end(p.cu, lastLabel));
            StatementTree last = u.statements.get(u.statements.size() - 1);
            int lastEnd = a.end(p.cu, last);
            int eol = p.text.indexOf('\n', lastEnd);
            String tail = p.text.substring(lastEnd, eol);
            if (!tail.isBlank()) {
                if (!tail.strip().startsWith("//")) throw new IllegalStateException("code after case " + u.labels + " on its line");
                lastEnd = eol;
            }
            u.textStart = colon + 1;
            u.textEnd = lastEnd;
            // a case that is one block (then maybe a break): the block's braces are left out (comments before it stay)
            if (u.statements.get(0) instanceof BlockTree b && (u.statements.size() == 1
                    || (u.statements.size() == 2 && u.statements.get(1) instanceof BreakTree br && br.getLabel() == null))) {
                String before2 = p.text.substring(colon + 1, a.start(p.cu, b));
                if (!before2.replaceAll("(?s)/\\*.*?\\*/", "").replaceAll("//[^\n]*", "").isBlank())
                    throw new IllegalStateException("code before the block of " + u.labels);
                u.braceOpen = a.start(p.cu, b);
                u.braceClose = a.end(p.cu, b) - 1;
            }
            // the breaks that leave the switch, and the rest of what the body must not do
            TreePath casePath = new TreePath(switchPath, c);
            for (StatementTree st : u.statements) {
                new TreePathScanner<Void, Void>() {
                    @Override public Void visitBreak(BreakTree node, Void v) {
                        if (node.getLabel() != null) throw new IllegalStateException("a labelled break in " + u.labels);
                        if (leavesSwitch(getCurrentPath(), p.sw)) u.breaks.add(new int[]{a.start(p.cu, node), a.end(p.cu, node)});
                        return null;
                    }
                    @Override public Void visitContinue(ContinueTree node, Void v) {
                        if (leavesSwitch(getCurrentPath(), p.sw)) throw new IllegalStateException("a continue out of " + u.labels);
                        return null;
                    }
                    @Override public Void visitReturn(ReturnTree node, Void v) {
                        if (!insideLambdaOrClass(getCurrentPath(), p.sw)) throw new IllegalStateException("a return in " + u.labels);
                        return super.visitReturn(node, v);
                    }
                    @Override public Void visitIdentifier(IdentifierTree node, Void v) {
                        Element e = a.trees.getElement(getCurrentPath());
                        if (e != null && (e.getKind() == ElementKind.LOCAL_VARIABLE || e.getKind() == ElementKind.PARAMETER)) {
                            VariableTree decl = p.locals.get(node.getName().toString());
                            if (decl != null && a.trees.getElement(a.trees.getPath(p.cu, decl)) == e) u.uses.add(node.getName().toString());
                            else {
                                TreePath dp = a.trees.getPath(e);
                                int dpos = dp == null ? -1 : a.start(p.cu, dp.getLeaf());
                                if (dpos >= p.switchStart && dpos < p.switchEnd && (dpos < caseStart || dpos >= a.end(p.cu, c)))
                                    throw new IllegalStateException("a variable of another case used in " + u.labels + ": " + node);
                            }
                        }
                        return super.visitIdentifier(node, v);
                    }
                    void assigned(ExpressionTree target) {
                        if (target instanceof IdentifierTree id && p.locals.containsKey(id.getName().toString())
                                && !id.getName().contentEquals(spec.answer)) {
                            Element e = a.trees.getElement(new TreePath(getCurrentPath(), target));
                            if (e == a.trees.getElement(a.trees.getPath(p.cu, p.locals.get(id.getName().toString()))))
                                throw new IllegalStateException(u.labels + " assigns " + id + ", which it receives");
                        }
                    }
                    @Override public Void visitAssignment(AssignmentTree node, Void v) { assigned(node.getVariable()); return super.visitAssignment(node, v); }
                    @Override public Void visitCompoundAssignment(CompoundAssignmentTree node, Void v) { assigned(node.getVariable()); return super.visitCompoundAssignment(node, v); }
                    @Override public Void visitUnary(UnaryTree node, Void v) { assigned(node.getExpression()); return super.visitUnary(node, v); }
                }.scan(new TreePath(casePath, st), null);
            }
            if (!dflt && canCompleteNormally(last, p.sw, a, p.cu)) throw new IllegalStateException("case " + u.labels + " falls into the next");
            if (dflt) {
                if (p.defaultUnit != null) throw new IllegalStateException("two defaults");
                p.defaultUnit = u;
            } else {
                Group g = p.spec.groupOf(u.labels.get(0));
                if (g == null) throw new IllegalStateException("action in no group: " + u.labels.get(0));
                for (String l : u.labels) if (p.spec.groupOf(l) != g) throw new IllegalStateException("labels of one case in two groups: " + u.labels);
                u.group = g;
                p.units.add(u);
            }
            // the next case's comments start after this one's last statement (and the comment on its line)
            prevEnd = a.end(p.cu, last);
            int eol2 = p.text.indexOf('\n', prevEnd);
            if (eol2 > 0 && p.text.substring(prevEnd, eol2).strip().startsWith("//")) prevEnd = eol2;
            firstLabelStart = -1;
        }
        if (!pending.isEmpty()) throw new IllegalStateException("labels with no body at the end: " + pending);
        Set<String> listed = new TreeSet<>();
        for (Group g : spec.groups) listed.addAll(g.actions);
        Set<String> found = new TreeSet<>();
        for (Unit u : p.units) found.addAll(u.labels);
        if (!listed.equals(found)) {
            Set<String> missing = new TreeSet<>(found); missing.removeAll(listed);
            Set<String> extra = new TreeSet<>(listed); extra.removeAll(found);
            throw new IllegalStateException("the groups and the switch differ: in no group " + missing + ", not in the switch " + extra);
        }
        }

        // ---- the members and who reaches them ----
        int prev = p.text.indexOf('{', a.start(p.cu, p.classTree) + p.text.substring(a.start(p.cu, p.classTree)).indexOf(p.simple)) + 1;
        List<BlockTree> staticBlocks = new ArrayList<>();
        for (Tree m : p.classTree.getMembers()) {
            int s = a.start(p.cu, m), e = a.end(p.cu, m);
            if (s < 0 || e < 0) continue;
            // A static initializer (CLASS-SPLIT.md stage 4, Main's) stays where it is, untouched: it has no name to put
            // in a group. What it uses of the handler's stays with it (stage 4e, MysqlTlsActions' jobs the restart
            // waits for), and a group may not name it: it would move away from the initializer that uses it.
            if (m instanceof BlockTree bt && bt.isStatic()) {
                staticBlocks.add(bt);
                prev = e;
                continue;
            }
            if (!(m instanceof MethodTree) && !(m instanceof VariableTree) && !(m instanceof ClassTree))
                throw new IllegalStateException("a member that is neither a method, a field nor a type: " + m.getKind());
            if (m instanceof ClassTree ct && ct.getKind() == Tree.Kind.CLASS && !ct.getModifiers().getFlags().contains(Modifier.STATIC))
                throw new IllegalStateException("an inner (not static) class: " + ct.getSimpleName());
            Member mem = new Member();
            mem.tree = m;
            mem.element = a.trees.getElement(new TreePath(classPath, m));
            mem.name = mem.element.getSimpleName().toString();
            int start = p.text.indexOf('\n', prev) + 1;
            if (start <= 0 || start > s) start = s;
            String before = p.text.substring(start, s);
            String stripped = before.replaceAll("(?s)/\\*.*?\\*/", "").replaceAll("//[^\n]*", "").strip();
            if (!stripped.isEmpty() && !stripped.startsWith("@")) throw new IllegalStateException("something other than comments before " + mem.name);
            int end = p.text.indexOf('\n', e);
            end = end < 0 ? p.text.length() : end + 1;
            if (!p.text.substring(e, end).isBlank() && !p.text.substring(e, end).strip().startsWith("//"))
                throw new IllegalStateException("code after " + mem.name + " on its line");
            mem.regionStart = start;
            mem.regionEnd = end;
            p.members.put(mem.element, mem);
            prev = e;
        }
        for (Member m : p.members.values())
            collectRefs(a, p, new TreePath(classPath, m.tree), p.method != null && m.tree == p.method ? p.sw : null, m.refs);
        p.staticInitializers = staticBlocks.size();
        for (BlockTree b : staticBlocks) {
            Set<Element> used = new HashSet<>();
            collectRefs(a, p, new TreePath(classPath, b), null, used);
            for (Element r : used) {
                Member x = p.members.get(r);
                if (x != null) x.initializer = true;
            }
        }
        // The members used from outside the handler stay in it.
        for (CompilationUnitTree other : a.units) {
            if (other == p.cu) continue;
            new TreePathScanner<Void, Void>() {
                void note() {
                    Member m = p.members.get(a.trees.getElement(getCurrentPath()));
                    if (m != null) {
                        m.external = true;
                        m.externalPkgs.add(other.getPackage() == null ? "" : other.getPackage().getPackageName().toString());
                    }
                }
                @Override public Void visitIdentifier(IdentifierTree node, Void v) { note(); return super.visitIdentifier(node, v); }
                @Override public Void visitMemberSelect(MemberSelectTree node, Void v) { note(); return super.visitMemberSelect(node, v); }
                @Override public Void visitMemberReference(MemberReferenceTree node, Void v) { note(); return super.visitMemberReference(node, v); }
            }.scan(other, null);
        }
        for (Unit u : p.units) {
            for (StatementTree st : u.statements) collectRefs(a, p, new TreePath(new TreePath(p.switchPath, caseOf(p.sw, st)), st), null, u.refs);
            ArrayDeque<Element> todo = new ArrayDeque<>(u.refs);
            Set<Element> seen = new LinkedHashSet<>();
            while (!todo.isEmpty()) {
                Element e = todo.pop();
                if (!seen.add(e)) continue;
                Member m = p.members.get(e);
                if (m == null) continue;
                m.reachedBy.add(u.group);
                todo.addAll(m.refs);
            }
        }
        // Mode members: the members each group names go to it (all of a name's overloads), whoever uses them; from
        // each, what it uses is reached by its group (up to the members another group names).
        if (spec.members) {
            for (Group g : spec.groups)
                for (String n : g.actions) {
                    boolean any = false;
                    for (Member m : p.members.values())
                        if (m.name.equals(n)) {
                            if (m.root != null) throw new IllegalStateException(n + " named by two groups");
                            if (overrides(a, m) || m.tree instanceof MethodTree mt && mt.getName().contentEquals("<init>"))
                                throw new IllegalStateException(n + " overrides or builds: it cannot move");
                            if (spec.owner != null && !(m.tree instanceof MethodTree))
                                throw new IllegalStateException(n + ": in mode owner a group names methods only (the state stays the handler's)");
                            m.root = g;
                            any = true;
                        }
                    if (!any) throw new IllegalStateException("no member named " + n + " (group " + g.simple() + ")");
                }
            for (Member r : p.members.values()) {
                if (r.root == null) continue;
                r.reachedBy.add(r.root);
                ArrayDeque<Element> todo = new ArrayDeque<>(r.refs);
                Set<Element> seen = new LinkedHashSet<>();
                while (!todo.isEmpty()) {
                    Element e = todo.pop();
                    if (!seen.add(e)) continue;
                    Member m = p.members.get(e);
                    if (m == null || m.root != null) continue;
                    m.reachedBy.add(r.root);
                    todo.addAll(m.refs);
                }
            }
        }
        // What stays: used from outside, by the default case or the method's other code, overriding, the switch's
        // method, by more than one group, by no group; and everything they use. (Mode members: never a named member.)
        Member methodMember = p.method == null ? null : memberOf(p, p.method);
        if (p.defaultUnit != null)
            for (StatementTree st : p.defaultUnit.statements)
                collectRefs(a, p, new TreePath(new TreePath(p.switchPath, caseOf(p.sw, st)), st), null, methodMember.refs);
        ArrayDeque<Member> stayTodo = new ArrayDeque<>();
        for (Member m : p.members.values())
            if (m.initializer && m.root != null)
                throw new IllegalStateException("a static initializer uses " + m.name + ", which " + m.root.simple() + " names: it stays with the initializer");
        for (Member m : p.members.values())
            if (m.root == null && (m.initializer || m.external || m == methodMember || m.reachedBy.size() != 1 || overrides(a, m)
                    || m.tree instanceof MethodTree mt && mt.getName().contentEquals("<init>")
                    || spec.owner != null && !(m.tree instanceof MethodTree) && !m.element.getModifiers().contains(Modifier.STATIC)))
                stayTodo.add(m);
        while (!stayTodo.isEmpty()) {
            Member m = stayTodo.pop();
            if (m.stays) continue;
            m.stays = true;
            for (Element r : m.refs) { Member x = p.members.get(r); if (x != null && !x.stays && x.root == null) stayTodo.add(x); }
        }
        for (Member m : p.members.values()) {
            m.to = m.root != null ? m.root : m.stays ? null : m.reachedBy.iterator().next();
            if (spec.owner == null && !m.reachedBy.isEmpty() && m.tree instanceof MethodTree mt && !m.element.getModifiers().contains(Modifier.STATIC)) {
                if (overrides(a, m) || m == methodMember) throw new IllegalStateException(m.name + " is used by a group but cannot become static");
                m.makeStatic = true;
            }
        }
        // A synchronized method locks its class's monitor (or its object's): moved to a group's class, or made static, it
        // would lock another one, and the check (texts without their modifiers) would not see it. Its lock goes in its
        // body first (lock mode), where it names the same class wherever the method goes.
        for (Member m : p.members.values())
            if ((m.to != null || m.makeStatic) && m.tree instanceof MethodTree && m.element.getModifiers().contains(Modifier.SYNCHRONIZED))
                throw new IllegalStateException(m.name + " is synchronized: " + (m.makeStatic ? "made static it would lock the class instead of its object"
                        : "moved it would lock " + m.to.simple() + " instead of " + p.simple) + ". Make the lock explicit first: java tools/JavaSplit.java lock <classpath> " + spec.cls);
        // A static method may use no instance member that stays one. (Mode owner: a moved instance method stays one,
        // and reaches the handler's instance members through the owner field: checkOwner.)
        if (spec.owner != null) checkOwner(a, p);
        for (Member m : p.members.values()) {
            if (!m.makeStatic && !(m.to != null)) continue;
            if (spec.owner != null && !m.element.getModifiers().contains(Modifier.STATIC)) continue;
            for (Element r : m.refs) {
                Member x = p.members.get(r);
                if (x != null && !(r instanceof TypeElement) && !r.getModifiers().contains(Modifier.STATIC) && !x.makeStatic)
                    throw new IllegalStateException(m.name + " uses the instance member " + x.name);
            }
            new TreePathScanner<Void, Void>() {
                @Override public Void visitIdentifier(IdentifierTree node, Void v) {
                    if ((node.getName().contentEquals("this") || node.getName().contentEquals("super")) && !thisToStatic(a, p, getCurrentPath()))
                        throw new IllegalStateException(m.name + " uses " + node + ": it cannot become static");
                    return super.visitIdentifier(node, v);
                }
                @Override public Void visitClass(ClassTree node, Void v) { return null; }
            }.scan(new TreePath(classPath, m.tree), null);
        }
        for (Unit u : p.units)
            for (StatementTree st : u.statements)
                new TreePathScanner<Void, Void>() {
                    @Override public Void visitIdentifier(IdentifierTree node, Void v) {
                        if ((node.getName().contentEquals("this") || node.getName().contentEquals("super")) && !thisToStatic(a, p, getCurrentPath()))
                            throw new IllegalStateException(u.labels + " uses " + node);
                        Element e = a.trees.getElement(getCurrentPath());
                        Member x = p.members.get(e);
                        if (x != null && !(e instanceof TypeElement) && !e.getModifiers().contains(Modifier.STATIC) && !x.makeStatic)
                            throw new IllegalStateException(u.labels + " uses the instance member " + x.name);
                        return super.visitIdentifier(node, v);
                    }
                    @Override public Void visitClass(ClassTree node, Void v) { return null; }
                }.scan(new TreePath(new TreePath(p.switchPath, caseOf(p.sw, st)), st), null);
        // The access each member needs: from another class of its package, package; from another package, public.
        for (Member m : p.members.values()) {
            Set<String> users = new LinkedHashSet<>();
            for (Member x : p.members.values()) if (x.refs.contains(m.element)) users.add(x.to == null ? p.pkg + "." + p.simple : x.to.qualified);
            for (Unit u : p.units) if (u.refs.contains(m.element)) users.add(u.group.qualified);
            String home = m.to == null ? p.pkg + "." + p.simple : m.to.qualified;
            String homePkg = home.substring(0, home.lastIndexOf('.'));
            for (String user : users) {
                if (user.equals(home)) continue;
                m.access = Math.max(m.access, user.substring(0, user.lastIndexOf('.')).equals(homePkg) ? 1 : 2);
            }
            // a member that moves keeps what the other files that use it need
            if (m.to != null) for (String pkg : m.externalPkgs) m.access = Math.max(m.access, pkg.equals(homePkg) ? 1 : 2);
        }
        for (Member m : p.members.values())
            if (m.to != null) {
                if (m.element instanceof TypeElement t) {
                    p.movedTypes.put(el.getBinaryName(t).toString(), m.to.qualified + "$" + t.getSimpleName());
                    p.movedTypes.put(t.getQualifiedName().toString(), m.to.qualified + "." + t.getSimpleName());
                } else p.movedKeys.put(key(m.element, el), key(m.element, el).replace(spec.cls + "#", m.to.qualified + "#"));
            }
        // Code that moves to another package and uses a declaration of another class of the handler's package that is
        // not public: that declaration (and the types around it) becomes public, as little as needed, and is listed.
        List<TreePath> away = new ArrayList<>();
        for (Unit u : p.units) if (!u.group.pkg().equals(p.pkg)) for (StatementTree st : u.statements) away.add(new TreePath(new TreePath(p.switchPath, caseOf(p.sw, st)), st));
        for (Member m : p.members.values()) if (m.to != null && !m.to.pkg().equals(p.pkg)) away.add(new TreePath(classPath, m.tree));
        for (TreePath path : away)
            new TreePathScanner<Void, Void>() {
                void note() {
                    Element e = a.trees.getElement(getCurrentPath());
                    if (e == null) return;
                    // declarations only (no locals), of another class of the handler's package, in our sources
                    Set<ElementKind> declarations = Set.of(ElementKind.FIELD, ElementKind.METHOD, ElementKind.CONSTRUCTOR, ElementKind.ENUM_CONSTANT,
                            ElementKind.CLASS, ElementKind.INTERFACE, ElementKind.ENUM, ElementKind.RECORD);
                    if (!declarations.contains(e.getKind())) return;
                    Element top = e;
                    while (top.getEnclosingElement() != null && top.getEnclosingElement().getKind() != ElementKind.PACKAGE) top = top.getEnclosingElement();
                    if (top == p.cls || a.trees.getPath(top) == null) return;   // the handler (its own rules), not ours
                    if (!a.elements.getPackageOf(top).getQualifiedName().contentEquals(p.pkg)) return;
                    for (Element x = e; x != null && x.getKind() != ElementKind.PACKAGE; x = x.getEnclosingElement())
                        if (declarations.contains(x.getKind()) && !x.getModifiers().contains(Modifier.PUBLIC)) p.widen.add(x);
                }
                @Override public Void visitIdentifier(IdentifierTree node, Void v) { note(); return super.visitIdentifier(node, v); }
                @Override public Void visitMemberSelect(MemberSelectTree node, Void v) { note(); return super.visitMemberSelect(node, v); }
                @Override public Void visitMemberReference(MemberReferenceTree node, Void v) { note(); return super.visitMemberReference(node, v); }
                @Override public Void visitNewClass(NewClassTree node, Void v) { note(); return super.visitNewClass(node, v); }
            }.scan(path, null);
        // Mode members: another file that uses a member which moves names it through the handler; that name becomes
        // its new class's, as the file wrote the handler's: a simple name (with an import of the new class when the
        // file imported the handler, in place of that import once nothing else uses the handler), or in full.
        // Reached any other way (a static import's bare name), it is refused.
        if (spec.members)
            for (CompilationUnitTree other : a.units) {
                if (other == p.cu) continue;
                String otherPkg = other.getPackage() == null ? "" : other.getPackage().getPackageName().toString();
                String otherText = a.sources.get(a.file(other));
                List<Edit> fe = new ArrayList<>();
                ImportTree handlerImport = null;
                for (ImportTree it : other.getImports())
                    if (!it.isStatic() && a.trees.getElement(new TreePath(new TreePath(new TreePath(other), it), it.getQualifiedIdentifier())) == p.cls)
                        handlerImport = it;
                Set<String> needed = new TreeSet<>();
                int[] handlerUses = {0};
                Set<Tree> requalified = java.util.Collections.newSetFromMap(new IdentityHashMap<>());
                new TreePathScanner<Void, Void>() {
                    Member moved() {
                        Member m = p.members.get(a.trees.getElement(getCurrentPath()));
                        return m != null && m.to != null ? m : null;
                    }
                    void requalify(ExpressionTree q, Member m) {
                        if (a.trees.getElement(new TreePath(getCurrentPath(), q)) != p.cls)
                            throw new IllegalStateException(a.file(other) + ": " + m.name + " reached through " + q);
                        requalified.add(q);
                        boolean simple = q instanceof IdentifierTree;
                        if (simple && !m.to.pkg().equals(otherPkg)) needed.add(m.to.qualified);
                        fe.add(new Edit(a.start(other, q), a.end(other, q), simple ? m.to.simple() : m.to.qualified));
                    }
                    @Override public Void visitImport(ImportTree node, Void v) { return null; }
                    // A tree without an end is not in the text: the type javac writes for a "var" ("var kept =
                    // DnsRecordsCheck.stsRecord;" holds a Function<String, MtaStsSetup.TxtReading> nobody wrote).
                    // Nothing to rename there; until 15/12/2026 it was an edit ending at -1 and the tool stopped.
                    boolean written(Tree node) { return a.end(other, node) >= 0; }
                    @Override public Void visitIdentifier(IdentifierTree node, Void v) {
                        if (!written(node)) return null;
                        Member m = moved();
                        if (m != null) throw new IllegalStateException(a.file(other) + ": " + m.name + " named alone (a static import?)");
                        if (a.trees.getElement(getCurrentPath()) == p.cls && a.end(other, node) >= 0 && !requalified.contains(node)) handlerUses[0]++;
                        return super.visitIdentifier(node, v);
                    }
                    @Override public Void visitMemberSelect(MemberSelectTree node, Void v) {
                        if (!written(node)) return null;
                        Member m = moved();
                        if (m != null && spec.owner != null && instanceMember(m)) {
                            // mode owner: a handler's instance method reached through a handler: the group's field after it
                            int id = a.end(other, node) - node.getIdentifier().length();
                            fe.add(new Edit(id, id, m.to.field + "."));
                            return super.visitMemberSelect(node, v);
                        }
                        if (m != null) { requalify(node.getExpression(), m); return null; }
                        if (a.trees.getElement(getCurrentPath()) == p.cls && a.end(other, node) >= 0) handlerUses[0]++;
                        return super.visitMemberSelect(node, v);
                    }
                    @Override public Void visitMemberReference(MemberReferenceTree node, Void v) {
                        if (!written(node)) return null;
                        Member m = moved();
                        if (m != null && spec.owner != null && instanceMember(m)) {
                            int qe = a.end(other, node.getQualifierExpression());
                            fe.add(new Edit(qe, qe, "." + m.to.field));
                            return super.visitMemberReference(node, v);
                        }
                        if (m != null) { requalify(node.getQualifierExpression(), m); scan(node.getTypeArguments(), v); return null; }
                        return super.visitMemberReference(node, v);
                    }
                }.scan(other, null);
                if (!needed.isEmpty()) {
                    if (handlerImport == null) throw new IllegalStateException(a.file(other) + ": the handler's simple name without its import");
                    // the new classes' imports where the handler's was; the handler's goes when nothing else uses it
                    int is = a.start(other, handlerImport), ie = otherText.indexOf('\n', is) + 1;
                    StringBuilder lines = new StringBuilder();
                    for (String n : needed) lines.append("import ").append(n).append(";\n");
                    if (handlerUses[0] == 0) fe.add(new Edit(is, ie, lines.toString()));
                    else fe.add(new Edit(ie, ie, lines.toString()));
                }
                if (!fe.isEmpty()) p.outside.put(a.file(other), fe);
            }
        // A doc comment of another file that names a member which moves would name nothing: refused, to be changed
        // by hand first (code of another file that uses a member keeps it in the handler; a comment does not).
        for (CompilationUnitTree other : a.units) {
            if (other == p.cu) continue;
            for (DocRef r : docRefs(a, new TreePath(other))) {
                Member x = r.element() == null ? null : p.members.get(r.element());
                if (x != null && x.to != null)
                    throw new IllegalStateException(a.file(other) + ": a doc comment names " + r.signature() + ", which moves to " + x.to.simple());
            }
        }
        return p;
    }

    /** A reference in a doc comment ({@link ...}, @see ...): where its text is, the text, what it names. */
    record DocRef(int start, int end, String signature, Element element) {
        /** The class in front of the member or type it names, as written ("" when none): before '#', or before the last '.'. */
        String qualifier() {
            int hash = signature.indexOf('#');
            if (hash >= 0) return signature.substring(0, hash);
            int dot = signature.lastIndexOf('.');
            return dot < 0 ? "" : signature.substring(0, dot);
        }
        /** The text that the qualifier takes, with its '.' when it is a type's ('#' stays). */
        int qualifierEnd() {
            String q = qualifier();
            return q.isEmpty() ? start : start + q.length() + (signature.indexOf('#') >= 0 ? 0 : 1);
        }
    }

    /** The references of every doc comment of the declarations under scope (scope's own included). */
    static List<DocRef> docRefs(Analysis a, TreePath scope) {
        List<DocRef> refs = new ArrayList<>();
        new TreePathScanner<Void, Void>() {
            @Override public Void visitClass(ClassTree n, Void v) { refs.addAll(docRefsOf(a, getCurrentPath())); return super.visitClass(n, v); }
            @Override public Void visitMethod(MethodTree n, Void v) { refs.addAll(docRefsOf(a, getCurrentPath())); return super.visitMethod(n, v); }
            @Override public Void visitVariable(VariableTree n, Void v) { refs.addAll(docRefsOf(a, getCurrentPath())); return super.visitVariable(n, v); }
        }.scan(scope, null);
        return refs;
    }

    /** The references of the doc comment of one declaration (none if it has none). */
    static List<DocRef> docRefsOf(Analysis a, TreePath decl) {
        DocCommentTree dc = a.trees.getDocCommentTree(decl);
        if (dc == null) return List.of();
        CompilationUnitTree cu = decl.getCompilationUnit();
        String text = a.sources.get(a.file(cu));
        DocSourcePositions dsp = a.trees.getSourcePositions();
        List<DocRef> refs = new ArrayList<>();
        new DocTreePathScanner<Void, Void>() {
            @Override public Void visitReference(ReferenceTree r, Void v) {
                int s = (int) dsp.getStartPosition(cu, dc, r), e = (int) dsp.getEndPosition(cu, dc, r);
                String sig = r.getSignature();
                if (s < 0 || e < s || e > text.length() || !text.substring(s, e).equals(sig))
                    throw new IllegalStateException(a.file(cu) + ": a doc reference not where javac says: " + sig);
                refs.add(new DocRef(s, e, sig, a.trees.getElement(getCurrentPath())));
                return null;
            }
        }.scan(new DocTreePath(decl, dc), null);
        return refs;
    }

    /** The text from..to with the qualifiers that name a class of the split taken out of its doc references. */
    static String withoutSplitQualifiers(String text, int from, int to, List<DocRef> refs, Set<String> splitClasses) {
        List<Edit> edits = new ArrayList<>();
        for (DocRef r : refs) if (namesSplitClass(r.qualifier(), splitClasses)) edits.add(new Edit(r.start(), r.qualifierEnd(), ""));
        return apply(text, from, to, edits);
    }

    static boolean namesSplitClass(String qualifier, Set<String> splitClasses) {
        if (qualifier.isEmpty()) return false;
        for (String c : splitClasses) if (c.equals(qualifier) || c.substring(c.lastIndexOf('.') + 1).equals(qualifier)) return true;
        return false;
    }

    /**
     * Whether a `this` is the qualifier of a method reference (this::method) to a member of the handler that is or
     * becomes static: then it is the class's name that it becomes, and nothing of the instance is used.
     */
    static boolean thisToStatic(Analysis a, Plan p, TreePath path) {
        if (!(path.getLeaf() instanceof IdentifierTree id) || !id.getName().contentEquals("this")) return false;
        if (!(path.getParentPath().getLeaf() instanceof MemberReferenceTree mr) || mr.getQualifierExpression() != id) return false;
        Element target = a.trees.getElement(path.getParentPath());
        Member x = p.members.get(target);
        return x != null && (x.makeStatic || target.getModifiers().contains(Modifier.STATIC));
    }

    static Member memberOf(Plan p, Tree t) {
        for (Member m : p.members.values()) if (m.tree == t) return m;
        throw new IllegalStateException("not a member: " + t);
    }

    static CaseTree caseOf(SwitchTree sw, StatementTree st) {
        for (CaseTree c : sw.getCases()) if (c.getStatements().contains(st)) return c;
        throw new IllegalStateException("statement in no case");
    }

    /**
     * Mode owner: what a moved instance method may not do, because it reads differently from the group's class. "super"
     * and "Handler.this" are refused; so is a member the handler inherits, reached without a name in front (hashCode()
     * would become the group's); so is a variable named like the owner field (it would hide it) or, anywhere in the
     * handler, like a group's field. A group's field must not be a name the handler already has.
     */
    static void checkOwner(Analysis a, Plan p) {
        Spec spec = p.spec;
        for (Group g : spec.groups)
            if (!g.pkg().equals(p.pkg)) throw new IllegalStateException("mode owner: " + g.qualified + " not in " + p.pkg + ", where the handler's fields reach it");
        Set<String> groupFields = new HashSet<>();
        for (Group g : spec.groups) groupFields.add(g.field);
        for (Member m : p.members.values())
            if (groupFields.contains(m.name)) throw new IllegalStateException("a group's field is already a name of " + p.simple + ": " + m.name);
        javax.lang.model.util.Types types = a.task.getTypes();
        for (Member m : p.members.values()) {
            boolean moved = m.to != null && !m.element.getModifiers().contains(Modifier.STATIC);
            new TreePathScanner<Void, Void>() {
                boolean nested() {
                    for (TreePath x = getCurrentPath().getParentPath(); x != null && x.getLeaf() != m.tree; x = x.getParentPath())
                        if (x.getLeaf() instanceof ClassTree) return true;
                    return false;
                }
                @Override public Void visitVariable(VariableTree node, Void v) {
                    String n = node.getName().toString();
                    if (moved && n.equals(spec.owner)) throw new IllegalStateException(m.name + ": a variable named " + n + " would hide the owner field");
                    if (groupFields.contains(n)) throw new IllegalStateException(m.name + ": a variable named " + n + " would hide a group's field");
                    return super.visitVariable(node, v);
                }
                @Override public Void visitIdentifier(IdentifierTree node, Void v) {
                    if (!moved) return super.visitIdentifier(node, v);
                    // A super inside a class nested in the method (an anonymous class's own constructor calls one,
                    // unseen) is that class's: the move does not touch it
                    if (node.getName().contentEquals("super") && !nested()) throw new IllegalStateException(m.name + " uses super");
                    Element e = a.trees.getElement(getCurrentPath());
                    if (e != null && (e.getKind() == ElementKind.METHOD || e.getKind() == ElementKind.FIELD) && !e.getModifiers().contains(Modifier.STATIC)
                            && e.getEnclosingElement() instanceof TypeElement owner && owner != p.cls && !nested()
                            && types.isSubtype(types.erasure(p.cls.asType()), types.erasure(owner.asType())))
                        throw new IllegalStateException(m.name + " uses " + node + ", which " + p.simple + " inherits, without a name in front");
                    return super.visitIdentifier(node, v);
                }
                @Override public Void visitMemberSelect(MemberSelectTree node, Void v) {
                    // H.this and H.super (or an interface's I.super) name the handler from inside: refused, nested or not
                    if (moved && (node.getIdentifier().contentEquals("this") || node.getIdentifier().contentEquals("super")))
                        throw new IllegalStateException(m.name + " uses " + node);
                    return super.visitMemberSelect(node, v);
                }
            }.scan(new TreePath(p.classPath, m.tree), null);
        }
    }

    static boolean overrides(Analysis a, Member m) {
        if (!(m.element instanceof ExecutableElement ex)) return false;
        TypeElement owner = (TypeElement) ex.getEnclosingElement();
        for (Element e : a.elements.getAllMembers(owner))
            if (e != ex && e instanceof ExecutableElement other && a.elements.overrides(ex, other, owner)) return true;
        return false;
    }

    /** The handler's members a piece of code uses (not counting, in the switch's method, the switch's cases). */
    static void collectRefs(Analysis a, Plan p, TreePath path, SwitchTree skip, Set<Element> out) {
        new TreePathScanner<Void, Void>() {
            void note() {
                Element e = a.trees.getElement(getCurrentPath());
                if (e != null && e.getEnclosingElement() == p.cls && (e.getKind() == ElementKind.FIELD || e.getKind() == ElementKind.METHOD
                        || e instanceof TypeElement)) out.add(e);
            }
            @Override public Void visitIdentifier(IdentifierTree node, Void v) { note(); return super.visitIdentifier(node, v); }
            @Override public Void visitMemberSelect(MemberSelectTree node, Void v) { note(); return super.visitMemberSelect(node, v); }
            @Override public Void visitMemberReference(MemberReferenceTree node, Void v) { note(); return super.visitMemberReference(node, v); }
            @Override public Void visitCase(CaseTree node, Void v) {
                if (skip != null && getCurrentPath().getParentPath().getLeaf() == skip) {
                    // the cases are not the method's: only the default's code is (it stays where the switch was)
                    if (!node.getExpressions().isEmpty()) return null;
                }
                return super.visitCase(node, v);
            }
        }.scan(path, null);
    }

    /** Whether a break or continue at this path leaves the switch (and not a loop or a switch inside it). */
    static boolean leavesSwitch(TreePath path, SwitchTree sw) {
        for (TreePath x = path.getParentPath(); x != null; x = x.getParentPath()) {
            Tree t = x.getLeaf();
            if (t == sw) return true;
            if (t instanceof ForLoopTree || t instanceof EnhancedForLoopTree || t instanceof WhileLoopTree || t instanceof DoWhileLoopTree
                    || t instanceof SwitchTree || t instanceof LambdaExpressionTree || t instanceof ClassTree) return false;
        }
        return false;
    }

    static boolean insideLambdaOrClass(TreePath path, SwitchTree sw) {
        for (TreePath x = path.getParentPath(); x != null && x.getLeaf() != sw; x = x.getParentPath())
            if (x.getLeaf() instanceof LambdaExpressionTree || x.getLeaf() instanceof ClassTree) return true;
        return false;
    }

    /** Conservative: true unless the statement surely ends by leaving the switch, throwing or returning. */
    static boolean canCompleteNormally(StatementTree st, SwitchTree sw, Analysis a, CompilationUnitTree cu) {
        if (st instanceof BreakTree || st instanceof ThrowTree || st instanceof ReturnTree) return false;
        if (st instanceof BlockTree b) return b.getStatements().isEmpty() || canCompleteNormally(b.getStatements().get(b.getStatements().size() - 1), sw, a, cu);
        if (st instanceof IfTree i) return i.getElseStatement() == null || canCompleteNormally(i.getThenStatement(), sw, a, cu) || canCompleteNormally(i.getElseStatement(), sw, a, cu);
        return true;
    }

    static int indentAt(String text, int pos) {
        int ls = text.lastIndexOf('\n', pos - 1) + 1;
        int i = ls;
        while (i < text.length() && text.charAt(i) == ' ') i++;
        return i - ls;
    }

    static int line(String text, int pos) {
        int n = 1;
        for (int i = 0; i < pos && i < text.length(); i++) if (text.charAt(i) == '\n') n++;
        return n;
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 3 || !(args[0].equals("split") && args.length == 3 || args[0].equals("check") && args.length == 4
                || args[0].equals("lock") && args.length == 3)) {
            System.err.println("usage: java tools/JavaSplit.java split <classpath> <spec> | check <classpath> <spec> <old-root>"
                    + " | lock <classpath> <class>");
            System.exit(2);
        }
        Path root = Path.of("").toAbsolutePath();
        if (args[0].equals("lock")) {
            System.exit(lock(root, args[1], args[2]));
        }
        Spec spec = readSpec(Path.of(args[2]));
        if (args[0].equals("split")) {
            Analysis before = analyze(root, args[1]);
            Plan plan = plan(before, spec);
            report(plan);
            Map<String, String> written = write(before, plan);
            for (Map.Entry<String, String> f : written.entrySet()) {
                Path out = root.resolve(f.getKey());
                Files.createDirectories(out.getParent());
                Files.writeString(out, f.getValue());
            }
            System.out.println("written: " + written.keySet());
            System.exit(check(before, plan, analyze(root, args[1])));
        } else {
            Analysis before = analyze(Path.of(args[3]).toAbsolutePath(), args[1]);
            Plan plan = plan(before, spec);
            System.exit(check(before, plan, analyze(root, args[1])));
        }
    }

    static void report(Plan p) {
        System.out.println("== " + p.spec.cls + ": " + p.units.size() + " cases, " + p.members.size() + " members");
        for (Group g : p.spec.groups) {
            List<String> moved = new ArrayList<>();
            for (Member m : p.members.values()) if (m.to == g) moved.add(m.name);
            System.out.println("  " + g.simple() + ": " + g.actions.size() + (p.spec.members ? " named" : " actions") + ", members " + moved);
        }
        List<String> stay = new ArrayList<>();
        for (Member m : p.members.values()) if (m.to == null && !m.reachedBy.isEmpty()) stay.add(m.name + (m.reachedBy.size() > 1 ? "(" + m.reachedBy.size() + " groups)" : "(stays)"));
        System.out.println("  shared, staying: " + stay);
        System.out.println("  locals carried: " + p.locals.keySet());
        List<String> w = new ArrayList<>();
        for (Element e : p.widen) w.add(e.getEnclosingElement().getSimpleName() + "." + e.getSimpleName());
        System.out.println("  made public for another package: " + w);
        if (!p.outside.isEmpty()) System.out.println("  other files naming a moved member: " + p.outside.keySet());
        boolean moved = p.members.values().stream().anyMatch(m -> m.to != null);
        if (p.staticInitializers > 0 && moved)
            System.out.println("  NOTE: the handler's static initializer runs when the handler is first used, which a moved member no"
                    + " longer does: check by hand what it registers (stage 4e: MysqlTlsActions' Let's Encrypt watchers)");
    }

    // ===================== the lock (stage 4f) =====================

    /** A static synchronized method of the class: its tree, and the old text of its body. */
    record Locked(String name, String key, String body, String indent) {}

    /** The lock mode: written, then checked against what it read. 0 if all is well. */
    static int lock(Path root, String classpath, String cls) throws IOException {
        Analysis before = analyze(root, classpath);
        TypeElement type = before.elements.getTypeElement(cls);
        if (type == null) throw new IllegalStateException("class not found: " + cls);
        TreePath path = before.trees.getPath(type);
        CompilationUnitTree cu = path.getCompilationUnit();
        String file = before.file(cu), text = before.sources.get(file);
        String simple = type.getSimpleName().toString();
        List<Edit> edits = new ArrayList<>();
        List<Locked> locked = new ArrayList<>();
        for (Tree t : ((ClassTree) path.getLeaf()).getMembers()) {
            if (!(t instanceof MethodTree mt) || mt.getBody() == null) continue;
            Set<Modifier> mods = mt.getModifiers().getFlags();
            if (!mods.contains(Modifier.SYNCHRONIZED)) continue;
            if (!mods.contains(Modifier.STATIC))
                throw new IllegalStateException(mt.getName() + " is synchronized on its object: not this mode's (it handles static methods)");
            int ms = before.start(cu, mt.getModifiers()), me = before.end(cu, mt.getModifiers());
            int w = text.indexOf("synchronized", ms);
            if (w < 0 || w >= me) throw new IllegalStateException(mt.getName() + ": the word synchronized not in its modifiers");
            int to = w + "synchronized".length();
            while (to < text.length() && text.charAt(to) == ' ') to++;
            edits.add(new Edit(w, to, ""));
            int bs = before.start(cu, mt.getBody()), be = before.end(cu, mt.getBody());
            String body = text.substring(bs, be);
            int lineStart = text.lastIndexOf('\n', before.start(cu, mt)) + 1;
            String indent = text.substring(lineStart, before.start(cu, mt));
            if (!indent.isBlank()) throw new IllegalStateException(mt.getName() + ": something before it on its line");
            String lock = "synchronized (" + simple + ".class) ";
            String now;
            if (!body.contains("\n")) {
                now = "{ " + lock + body + " }";
            } else {
                if (!body.startsWith("{\n") || !body.endsWith("\n" + indent + "}"))
                    throw new IllegalStateException(mt.getName() + ": its body's braces are not on lines of their own");
                String inner = body.substring(2, body.length() - indent.length() - 1);
                StringBuilder b = new StringBuilder("{\n").append(indent).append("    ").append(lock).append("{\n");
                for (String l : inner.split("\n", -1)) {
                    if (l.isEmpty()) b.append("\n");
                    else b.append("    ").append(l).append("\n");
                }
                b.setLength(b.length() - 1);   // the last split piece is the empty one after the inner text's newline
                b.append(indent).append("    }\n").append(indent).append("}");
                now = b.toString();
            }
            edits.add(new Edit(bs, be, now));
            ExecutableElement e = (ExecutableElement) before.trees.getElement(new TreePath(path, mt));
            locked.add(new Locked(mt.getName().toString(), key(e, before.elements), body, indent));
        }
        if (locked.isEmpty()) { System.out.println(cls + ": no static synchronized method, nothing to do"); return 0; }
        edits.sort((x, y) -> Integer.compare(y.start, x.start));
        String written = text;
        for (Edit e : edits) written = written.substring(0, e.start) + e.text + written.substring(e.end);
        Files.writeString(root.resolve(file), written);
        System.out.println(cls + ": the lock made explicit in " + locked.size() + " methods " + locked.stream().map(Locked::name).toList());
        return checkLock(before, root, classpath, cls, file, locked);
    }

    /** The lock mode's check, on the sources analysed again. */
    static int checkLock(Analysis before, Path root, String classpath, String cls, String file, List<Locked> locked) throws IOException {
        failures = 0;
        System.out.println("\n== The check of the lock made explicit in " + cls + " ==");
        Analysis after = analyze(root, classpath);
        ok("it compiles (src/main/java and tests together)", true, null);
        TypeElement type = after.elements.getTypeElement(cls);
        TreePath path = after.trees.getPath(type);
        CompilationUnitTree cu = path.getCompilationUnit();
        String text = after.sources.get(file);
        Map<String, MethodTree> methods = new HashMap<>();
        for (Tree t : ((ClassTree) path.getLeaf()).getMembers())
            if (t instanceof MethodTree mt) methods.put(key(after.trees.getElement(new TreePath(path, mt)), after.elements), mt);
        int good = 0;
        List<int[]> ranges = new ArrayList<>();
        for (Locked l : locked) {
            MethodTree mt = methods.get(l.key());
            if (mt == null) { ok(l.name() + " is still there, with the same parameters", false, l.key()); continue; }
            Set<Modifier> mods = mt.getModifiers().getFlags();
            List<? extends StatementTree> st = mt.getBody().getStatements();
            boolean shape = mods.contains(Modifier.STATIC) && !mods.contains(Modifier.SYNCHRONIZED) && st.size() == 1
                    && st.get(0) instanceof com.sun.source.tree.SynchronizedTree sy;
            if (!shape) { ok(l.name() + ": static, not synchronized, one synchronized statement", false, null); continue; }
            com.sun.source.tree.SynchronizedTree sy = (com.sun.source.tree.SynchronizedTree) st.get(0);
            ExpressionTree on = sy.getExpression();
            while (on instanceof com.sun.source.tree.ParenthesizedTree pt) on = pt.getExpression();
            boolean sameClass = on instanceof MemberSelectTree sel && sel.getIdentifier().contentEquals("class")
                    && type.equals(after.trees.getElement(new TreePath(new TreePath(new TreePath(path, mt), sy), sel.getExpression())));
            if (!sameClass) { ok(l.name() + ": synchronized on " + type.getSimpleName() + ".class, this class", false, String.valueOf(on)); continue; }
            String block = text.substring(after.start(cu, sy.getBlock()), after.end(cu, sy.getBlock()));
            String expected;
            if (!l.body().contains("\n")) expected = l.body();
            else {
                StringBuilder b = new StringBuilder();
                for (String line : l.body().split("\n", -1)) b.append(line.isEmpty() ? "" : "    " + line).append("\n");
                expected = b.substring(0, b.length() - 1);
                // the old body's first line is "{" and gains no indentation of its own: it sits after "synchronized (...) "
                expected = "{" + expected.substring("    {".length());
            }
            if (!block.equals(expected)) {
                ok(l.name() + ": its body the same, four spaces further right", false, firstDifference(expected, block));
                continue;
            }
            ranges.add(new int[]{after.start(cu, mt), after.end(cu, mt)});
            good++;
        }
        ok(good + " of " + locked.size() + " methods: static, one block synchronized on " + type.getSimpleName() + ".class, the same body", good == locked.size(), null);
        // the rest of the file: the old text without the locked methods equals the new one without them
        String old = before.sources.get(file);
        CompilationUnitTree ocu = before.unitOf.get(file);
        TypeElement otype = before.elements.getTypeElement(cls);
        TreePath opath = before.trees.getPath(otype);
        List<int[]> oranges = new ArrayList<>();
        Set<String> keys = new HashSet<>();
        for (Locked l : locked) keys.add(l.key());
        for (Tree t : ((ClassTree) opath.getLeaf()).getMembers())
            if (t instanceof MethodTree mt && keys.contains(key(before.trees.getElement(new TreePath(opath, mt)), before.elements)))
                oranges.add(new int[]{before.start(ocu, mt), before.end(ocu, mt)});
        ok("the rest of " + file + " the same", without(old, oranges).equals(without(text, ranges)), null);
        int others = 0, changed = 0;
        for (Map.Entry<String, String> f : before.sources.entrySet()) {
            if (f.getKey().equals(file)) continue;
            others++;
            if (!f.getValue().equals(after.sources.get(f.getKey()))) changed++;
        }
        ok("the other files the same (" + others + ")", changed == 0, changed + " changed");
        System.out.println(failures == 0 ? "\nALL OK" : "\n" + failures + " CHECKS FAILED");
        return failures == 0 ? 0 : 1;
    }

    /** Where two texts part, for a message. */
    static String firstDifference(String a, String b) {
        int i = 0;
        while (i < a.length() && i < b.length() && a.charAt(i) == b.charAt(i)) i++;
        return "at " + i + ": expected \"" + a.substring(i, Math.min(a.length(), i + 60)).replace("\n", "\\n") + "\" got \""
                + b.substring(i, Math.min(b.length(), i + 60)).replace("\n", "\\n") + "\"";
    }

    // ===================== the writing =====================

    /** A replacement in the handler's text: [start, end) becomes text. */
    record Edit(int start, int end, String text) {}

    static String apply(String text, int from, int to, List<Edit> edits) {
        List<Edit> inside = new ArrayList<>();
        for (Edit e : edits) {
            if (e.end() < e.start()) throw new IllegalStateException("an edit that ends before it starts: " + e);
            if (e.start() >= from && e.end() <= to) inside.add(e);
        }
        // At the same place the longer edit first: an empty one there then goes in front of it, and is not refused as an
        // overlap (stage 4k: a method with no modifiers has an empty range for them where its return type starts, and
        // the check takes "AcmeManager." away from the same place, in "AcmeManager.CertificateResult daily()")
        inside.sort(Comparator.comparingInt(Edit::start).thenComparingInt(Edit::end).reversed());
        StringBuilder b = new StringBuilder(text.substring(from, to));
        int last = Integer.MAX_VALUE;
        Edit previous = null;
        for (Edit e : inside) {
            // The same edit twice is one (stage 4b): an anonymous class's type is in the tree twice, as the type created
            // and as the type its body extends, at the same place. Two different edits there still overlap.
            if (e.equals(previous)) continue;
            previous = e;
            if (e.end() > last) throw new IllegalStateException("edits overlap at " + e.start());
            b.replace(e.start() - from, e.end() - from, e.text());
            last = e.start();
        }
        return b.toString();
    }

    /** Where a piece of the handler's code will live: a group, or the handler (null). */
    static Group homeOf(Plan p, int pos) {
        for (Unit u : p.units) if (pos >= u.textStart && pos < u.textEnd) return u.group;
        for (Member m : p.members.values()) if (pos >= m.regionStart && pos < m.regionEnd) return m.to;
        return null;
    }

    static String simpleOf(Plan p, Group g) { return g == null ? p.simple : g.simple(); }

    /** How code living in here names the class owner (a group, or the handler when null): simple in its package. */
    static String nameIn(Plan p, Group here, Group owner) {
        String herePkg = here == null ? p.pkg : here.pkg(), ownerPkg = owner == null ? p.pkg : owner.pkg();
        return herePkg.equals(ownerPkg) ? simpleOf(p, owner) : owner == null ? p.spec.cls : owner.qualified;
    }

    /** The edits every piece needs: a class's name in front of a member that lives elsewhere, breaks, modifiers. */
    static List<Edit> edits(Analysis a, Plan p) {
        List<Edit> edits = new ArrayList<>();
        String owner = p.spec.owner;
        // the class in front of a member that will live in another class than the code using it
        new TreePathScanner<Void, Void>() {
            Member target(TreePath path) {
                Element e = a.trees.getElement(path);
                return e == null ? null : p.members.get(e);
            }
            @Override public Void visitIdentifier(IdentifierTree node, Void v) {
                Member x = target(getCurrentPath());
                int pos = a.start(p.cu, node);
                if (owner != null && pos >= 0) {
                    Group here = homeOf(p, pos);
                    // the handler's "this" in a moved method is the owner field (inside a class there, that class's)
                    if (node.getName().contentEquals("this")) {
                        if (here != null && !nestedClass(p, getCurrentPath(), pos)) edits.add(new Edit(pos, a.end(p.cu, node), owner));
                        return null;
                    }
                    if (x != null && instanceMember(x)) {
                        String q = ownerPrefix(p, here, x.to);
                        if (!q.isEmpty()) edits.add(new Edit(pos, pos, q));
                        return super.visitIdentifier(node, v);
                    }
                }
                if (x != null && pos >= 0 && !(pos >= p.switchStart && pos < p.switchEnd && homeOf(p, pos) == null && !inDefault(p, pos))) {
                    Group here = homeOf(p, pos);
                    if (here != x.to) edits.add(new Edit(pos, pos, simpleOf(p, x.to) + "."));
                }
                return super.visitIdentifier(node, v);
            }
            @Override public Void visitMemberSelect(MemberSelectTree node, Void v) {
                Member x = target(getCurrentPath());
                if (owner != null) {
                    ExpressionTree q = node.getExpression();
                    int qs = a.start(p.cu, q), qe = a.end(p.cu, q);
                    boolean viaThis = q instanceof IdentifierTree id && id.getName().contentEquals("this");
                    Group here = homeOf(p, qs);
                    if (x != null && instanceMember(x)) {
                        if (viaThis) {
                            // this.m: the handler's this, which reads as where m lives now from where the code lives now
                            String rep = ownerPrefix(p, here, x.to);
                            if (!rep.isEmpty()) edits.add(new Edit(qs, qe + 1, rep));
                            return null;
                        }
                        // through another expression that is a handler: the group's field after it
                        if (x.to != null) {
                            int id = a.end(p.cu, node) - node.getIdentifier().length();
                            edits.add(new Edit(id, id, x.to.field + "."));
                        }
                        return super.visitMemberSelect(node, v);
                    }
                    if (viaThis && x == null && here != null && !nestedClass(p, getCurrentPath(), qs))
                        throw new IllegalStateException("this." + node.getIdentifier() + " in a moved method: not a member of " + p.simple);
                }
                if (x != null && x.to != null) {
                    Element q = a.trees.getElement(new TreePath(getCurrentPath(), node.getExpression()));
                    if (q != p.cls) throw new IllegalStateException("a moved member reached through " + node.getExpression() + ": " + node);
                    edits.add(new Edit(a.start(p.cu, node.getExpression()), a.end(p.cu, node.getExpression()), x.to.simple()));
                    return null;
                }
                return super.visitMemberSelect(node, v);
            }
            @Override public Void visitMemberReference(MemberReferenceTree node, Void v) {
                Member x = target(getCurrentPath());
                if (x != null) {
                    // Handler::m and this::m name the class where m lives now (this:: only to a method that is or
                    // becomes static); a reference through anything else to a member that moves or changes is refused.
                    Element q = a.trees.getElement(new TreePath(getCurrentPath(), node.getQualifierExpression()));
                    boolean viaThis = node.getQualifierExpression() instanceof IdentifierTree id && id.getName().contentEquals("this");
                    boolean viaClass = q == p.cls;
                    int qs = a.start(p.cu, node.getQualifierExpression()), qe = a.end(p.cu, node.getQualifierExpression());
                    if (owner != null && instanceMember(x)) {
                        Group here = homeOf(p, qs);
                        if (viaThis) {
                            String rep = ownerPrefix(p, here, x.to);
                            if (!rep.isEmpty()) edits.add(new Edit(qs, qe, rep.substring(0, rep.length() - 1)));
                            return null;
                        }
                        if (x.to != null) edits.add(new Edit(qe, qe, "." + x.to.field));
                        return super.visitMemberReference(node, v);
                    }
                    if (viaClass && x.to != null) edits.add(new Edit(qs, qe, x.to.simple()));
                    else if (viaThis && (x.makeStatic || x.to != null)) edits.add(new Edit(qs, qe, simpleOf(p, x.to)));
                    else if (!viaClass && !viaThis && (x.to != null || x.makeStatic))
                        throw new IllegalStateException("a reference to a moved member through " + node.getQualifierExpression());
                }
                return super.visitMemberReference(node, v);
            }
        }.scan(p.classPath, null);
        // the doc comments' references ({@link #m}, @see Handler#m) name the class where the member lives, when the
        // comment goes to another class; the handler itself by its full name from another package
        for (DocRef r : docRefs(a, p.classPath)) {
            Element e = r.element();
            Group here = homeOf(p, r.start());
            String q = r.qualifier();
            boolean member = r.signature().indexOf('#') >= 0;
            if (e == p.cls) {
                if (!member && q.isEmpty() && here != null && !here.pkg().equals(p.pkg)) edits.add(new Edit(r.start(), r.end(), p.spec.cls));
                continue;
            }
            Member x = e == null ? null : p.members.get(e);
            if (x == null) continue;
            if (q.isEmpty()) {
                if (here != x.to) edits.add(new Edit(r.start(), r.start(), nameIn(p, here, x.to) + (member ? "" : ".")));
            } else if (q.equals(p.simple) || q.equals(p.spec.cls)) {
                if (x.to != null) edits.add(new Edit(r.start(), r.start() + q.length(), nameIn(p, here, x.to)));
            } else throw new IllegalStateException("a doc reference to " + x.name + " through " + q + ": " + r.signature());
        }
        // the breaks that leave the switch
        for (Unit u : p.units) for (int[] br : u.breaks) edits.add(new Edit(br[0], br[1], "return " + p.spec.answer + ";"));
        // the modifiers: static, the access
        for (Member m : p.members.values()) {
            Tree mods = m.tree instanceof MethodTree mt ? mt.getModifiers() : m.tree instanceof VariableTree vt ? vt.getModifiers()
                    : ((ClassTree) m.tree).getModifiers();
            int ms = a.start(p.cu, mods), me = a.end(p.cu, mods);
            Set<Modifier> has = m.element.getModifiers();
            boolean empty = ms < 0 || me <= ms;
            int typeStart = m.tree instanceof ClassTree ? modifiersRangeAny(a, p.cu, m.tree)[1]
                    : a.start(p.cu, m.tree instanceof MethodTree mt ? (mt.getReturnType() != null ? mt.getReturnType() : mt) : ((VariableTree) m.tree).getType());
            if (m.access == 2 && !has.contains(Modifier.PUBLIC)) {
                if (has.contains(Modifier.PRIVATE) || has.contains(Modifier.PROTECTED)) {
                    String word = has.contains(Modifier.PRIVATE) ? "private" : "protected";
                    int w = p.text.indexOf(word, ms);
                    edits.add(new Edit(w, w + word.length(), "public"));
                } else edits.add(new Edit(empty ? typeStart : ms, empty ? typeStart : ms, "public "));
            } else if (m.access == 1 && has.contains(Modifier.PRIVATE)) {
                int w = p.text.indexOf("private", ms);
                int to = w + "private".length();
                while (to < p.text.length() && p.text.charAt(to) == ' ') to++;
                edits.add(new Edit(w, to, ""));
            }
            if (m.makeStatic) {
                // after the access word (or at the start of the type)
                int at = typeStart;
                for (String word : new String[]{"final", "synchronized"}) {
                    int w = empty ? -1 : p.text.indexOf(word + " ", ms);
                    if (w >= 0 && w < me) at = Math.min(at, w);
                }
                edits.add(new Edit(at, at, "static "));
            }
        }
        return edits;
    }

    /** Mode owner: a field or method of the handler's instances (not static, not a type). */
    static boolean instanceMember(Member x) {
        return !(x.element instanceof TypeElement) && !x.element.getModifiers().contains(Modifier.STATIC);
    }

    /**
     * Mode owner: what code living in `here` (a group, or the handler when null) writes in front of an instance member
     * living in `to`: nothing in the same class; the group's field from the handler; the owner field from a group, and
     * the other group's field after it.
     */
    static String ownerPrefix(Plan p, Group here, Group to) {
        if (here == to) return "";
        if (here == null) return to.field + ".";
        return p.spec.owner + "." + (to == null ? "" : to.field + ".");
    }

    /** Whether the code at path, in a member of the handler, is inside a class declared in that member. */
    static boolean nestedClass(Plan p, TreePath path, int pos) {
        Tree member = null;
        for (Member m : p.members.values()) if (pos >= m.regionStart && pos < m.regionEnd) member = m.tree;
        for (TreePath x = path.getParentPath(); x != null && x.getLeaf() != member; x = x.getParentPath())
            if (x.getLeaf() instanceof ClassTree) return true;
        return false;
    }

    static boolean inDefault(Plan p, int pos) {
        return p.defaultUnit != null && pos >= p.defaultUnit.textStart && pos < p.defaultUnit.textEnd;
    }

    /** The lines of a piece moved left by as much as its first line is indented beyond `to` (never into code). */
    static String reindent(String text, int to) {
        List<String> lines = new ArrayList<>(List.of(text.split("\n", -1)));
        while (!lines.isEmpty() && lines.get(0).isBlank()) lines.remove(0);
        while (!lines.isEmpty() && lines.get(lines.size() - 1).isBlank()) lines.remove(lines.size() - 1);
        int min = Integer.MAX_VALUE;
        for (String l : lines) if (!l.isBlank()) min = Math.min(min, l.length() - l.stripLeading().length());
        if (lines.isEmpty()) return "";
        int shift = min - to;
        StringBuilder b = new StringBuilder();
        for (String l : lines) {
            if (l.isBlank()) b.append('\n');
            else if (shift >= 0) b.append(l.substring(shift)).append('\n');
            else b.append(" ".repeat(-shift)).append(l).append('\n');
        }
        return b.toString();
    }

    static String declText(Plan p, Analysis a, VariableTree v) {
        String t = p.text.substring(a.start(p.cu, v), a.end(p.cu, v));
        return t.endsWith(";") ? t : t + ";";
    }

    static String typeText(Plan p, Analysis a, VariableTree v) {
        return p.text.substring(a.start(p.cu, v.getType()), a.end(p.cu, v.getType()));
    }

    /**
     * The record's components: the variables the cases use, in the method's order. The answer too when the method
     * gives it a value before the switch: an action fills that same object, so that when it fails half way the
     * handler's catch adds its error to what the action had written, as it did to the switch's.
     */
    static List<String> carried(Plan p) {
        Set<String> used = new LinkedHashSet<>();
        for (Unit u : p.units) used.addAll(u.uses);
        if (answerCarried(p)) used.add(p.spec.answer);
        List<String> out = new ArrayList<>();
        for (String name : p.locals.keySet()) if (used.contains(name) && (!name.equals(p.spec.answer) || answerCarried(p))) out.add(name);
        return out;
    }

    static boolean answerCarried(Plan p) {
        return p.locals.get(p.spec.answer).getInitializer() != null;
    }

    /** The imports of the handler a piece of code needs, plus the types of the handler's package it uses. */
    static Set<String> importsFor(Analysis a, Plan p, String pkg, List<int[]> ranges, Set<String> extra) {
        Set<TypeElement> types = new LinkedHashSet<>();
        new TreePathScanner<Void, Void>() {
            boolean in(Tree t) {
                int s = a.start(p.cu, t);
                for (int[] r : ranges) if (s >= r[0] && s < r[1]) return true;
                return false;
            }
            @Override public Void visitIdentifier(IdentifierTree node, Void v) {
                if (in(node) && a.trees.getElement(getCurrentPath()) instanceof TypeElement t) types.add(t);
                return super.visitIdentifier(node, v);
            }
        }.scan(p.classPath, null);
        Set<String> out = new TreeSet<>(extra);
        for (ImportTree imp : p.cu.getImports()) {
            String name = imp.getQualifiedIdentifier().toString();
            if (imp.isStatic()) { out.add("static " + name); continue; }
            boolean wild = name.endsWith(".*");
            for (TypeElement t : types) {
                String q = t.getQualifiedName().toString();
                if (wild ? q.substring(0, q.lastIndexOf('.')).equals(name.substring(0, name.length() - 2)) : q.equals(name)) { out.add(name); break; }
            }
        }
        for (TypeElement t : types) {
            String tp = a.elements.getPackageOf(t).getQualifiedName().toString();
            if (tp.equals(p.pkg) && !tp.equals(pkg) && t.getEnclosingElement() instanceof PackageElement) out.add(t.getQualifiedName().toString());
        }
        return out;
    }

    static String importBlock(Set<String> imports) {
        StringBuilder b = new StringBuilder();
        for (String i : imports) b.append("import ").append(i).append(";\n");
        return b.toString();
    }

    static Map<String, String> write(Analysis a, Plan p) {
        Spec spec = p.spec;
        List<Edit> edits = edits(a, p);
        Map<String, String> out = new LinkedHashMap<>();
        if (spec.members) return writeMembers(a, p, edits, out);
        VariableTree answerDecl = p.locals.get(spec.answer);
        String answerType = typeText(p, a, answerDecl);
        List<String> carried = carried(p);
        Set<String> handlerLocals = p.locals.keySet();
        String handlerVar = handlerLocals.contains("handler") ? "actionHandler" : "handler";
        boolean otherPackage = spec.groups.stream().anyMatch(g -> !g.pkg().equals(p.pkg));
        String shared = otherPackage ? "public " : "";

        // ---- the record of the call and the interface of an action ----
        List<int[]> callTypes = new ArrayList<>();
        StringBuilder components = new StringBuilder();
        for (String c : carried) {
            VariableTree v = p.locals.get(c);
            callTypes.add(new int[]{a.start(p.cu, v.getType()), a.end(p.cu, v.getType())});
            components.append(components.length() == 0 ? "" : ", ").append(typeText(p, a, v)).append(' ').append(c);
        }
        String dir = "src/main/java/" + p.pkg.replace('.', '/') + "/";
        out.put(dir + spec.call + ".java", "package " + p.pkg + ";\n\n" + importBlock(importsFor(a, p, p.pkg, callTypes, Set.of()))
                + (callTypes.isEmpty() ? "" : "\n")
                + "/**\n * What an action of {@link " + p.simple + "} receives from the request it answers (CLASS-SPLIT.md, stage 3): the\n"
                + " * variables of " + p.simple + "." + spec.method + " that its case used.\n */\n"
                + shared + "record " + spec.call + "(" + components + ") {\n}\n");
        callTypes.add(new int[]{a.start(p.cu, answerDecl.getType()), a.end(p.cu, answerDecl.getType())});
        out.put(dir + spec.action + ".java", "package " + p.pkg + ";\n\n"
                + importBlock(importsFor(a, p, p.pkg, List.<int[]>of(new int[]{a.start(p.cu, answerDecl.getType()), a.end(p.cu, answerDecl.getType())}), Set.of()))
                + "\n/** An action of {@link " + p.simple + "}: its answer to a call (CLASS-SPLIT.md, stage 3). */\n@FunctionalInterface\n"
                + shared + "interface " + spec.action + " {\n    " + answerType + " run(" + spec.call + " call) throws Exception;\n}\n");

        // ---- the groups ----
        for (Group g : spec.groups) {
            boolean away = !g.pkg().equals(p.pkg);
            List<int[]> ranges = new ArrayList<>();
            StringBuilder body = new StringBuilder();
            for (Member m : p.members.values())
                if (m.to == g && m.tree instanceof VariableTree) { body.append(apply(p.text, m.regionStart, m.regionEnd, edits)); ranges.add(new int[]{m.regionStart, m.regionEnd}); }
            for (Unit u : p.units) {
                if (u.group != g) continue;
                ranges.add(new int[]{u.textStart, u.textEnd});
                if (body.length() > 0) body.append('\n');
                String labels = u.labels.size() == 1 ? "The action \"" + u.labels.get(0) + "\"."
                        : "The actions " + String.join(", ", u.labels.stream().map(l -> "\"" + l + "\"").toList()) + ".";
                body.append("    /** ").append(labels).append(" */\n");
                if (!u.leading.isEmpty()) body.append(reindent(u.leading, 4));
                body.append("    ").append(away ? "public " : "").append("static ").append(answerType).append(' ').append(u.methodName())
                    .append('(').append(spec.call).append(" call) throws Exception {\n");
                for (String c : carried)
                    if (u.uses.contains(c) || c.equals(spec.answer)) body.append("        ").append(typeText(p, a, p.locals.get(c))).append(' ').append(c).append(" = call.").append(c).append("();\n");
                if (!answerCarried(p)) body.append("        ").append(declText(p, a, answerDecl)).append('\n');
                if (u.braceOpen < 0) body.append(reindent(apply(p.text, u.textStart, u.textEnd, edits), 8));
                else {
                    // the comments before the block, the block's inside, the break after it: each at the method's indentation
                    body.append(reindent(apply(p.text, u.textStart, u.braceOpen, edits), 8));
                    body.append(reindent(apply(p.text, u.braceOpen + 1, u.braceClose, edits), 8));
                    body.append(reindent(apply(p.text, u.braceClose + 1, u.textEnd, edits), 8));
                }
                body.append("    }\n");
            }
            for (Member m : p.members.values())
                if (m.to == g && (m.tree instanceof MethodTree || m.tree instanceof ClassTree)) {
                    body.append(body.length() > 0 && !body.toString().endsWith("\n\n") ? "\n" : "");
                    String region = apply(p.text, m.regionStart, m.regionEnd, edits);
                    body.append(region.startsWith("\n") ? region.substring(1) : region);
                    ranges.add(new int[]{m.regionStart, m.regionEnd});
                }
            // the types of the variables the tool writes at each method's start
            ranges.add(new int[]{a.start(p.cu, answerDecl.getType()), a.end(p.cu, answerDecl.getType())});
            for (String c : carried) ranges.add(new int[]{a.start(p.cu, p.locals.get(c).getType()), a.end(p.cu, p.locals.get(c).getType())});
            Set<String> extra = new TreeSet<>();
            if (away) { extra.add(p.pkg + "." + p.simple); extra.add(p.pkg + "." + spec.call); }
            // (a moved member is used by its own group only: no group needs another one)
            String imports = importBlock(importsFor(a, p, g.pkg(), ranges, extra));
            String text = "package " + g.pkg() + ";\n\n" + imports + (imports.isEmpty() ? "" : "\n")
                    + "/**\n * " + wrap(g.doc, " * ") + "\n *\n * <p>Actions of {@link " + (away ? p.pkg + "." : "") + p.simple
                    + "}, answered from its table (CLASS-SPLIT.md, stage 3).\n */\n"
                    + (away ? "public " : "") + "final class " + g.simple() + " {\n\n    private " + g.simple() + "() {}\n\n"
                    + body.toString().stripTrailing() + "\n}\n";
            out.put(g.file(), text);
        }

        // ---- the handler: the moved members gone, the switch replaced, the table ----
        List<Edit> handlerEdits = new ArrayList<>();
        for (Edit e : edits) {
            if (e.start() >= p.switchStart && e.end() <= p.switchEnd) continue;
            boolean moved = false;
            for (Member m : p.members.values()) if (m.to != null && e.start() >= m.regionStart && e.end() <= m.regionEnd) moved = true;
            if (!moved) handlerEdits.add(e);
        }
        for (Member m : p.members.values()) if (m.to != null) handlerEdits.add(new Edit(m.regionStart, m.regionEnd, ""));
        String ind = " ".repeat(p.switchIndent);
        StringBuilder dispatch = new StringBuilder();
        dispatch.append(spec.action).append(' ').append(handlerVar).append(" = ACTIONS.get(").append(p.selector).append(");\n");
        dispatch.append(ind).append("if (").append(handlerVar).append(" != null) ").append(spec.answer).append(" = ").append(handlerVar)
                .append(".run(new ").append(spec.call).append("(").append(String.join(", ", carried)).append("));\n");
        if (p.defaultUnit != null) {
            Unit d = p.defaultUnit;
            List<Edit> dEdits = new ArrayList<>(edits);
            StatementTree last = d.statements.get(d.statements.size() - 1);
            int ls = a.start(p.cu, last), le = a.end(p.cu, last);
            for (int[] br : d.breaks) if (br[0] != ls) throw new IllegalStateException("a break inside the default case");
            int textEnd = d.textEnd;
            if (last instanceof BreakTree) textEnd = ls;
            dispatch.append(ind).append("else {\n").append(reindent(apply(p.text, d.textStart, textEnd, dEdits), p.switchIndent + 4)).append(ind).append("}");
        } else dispatch.setLength(dispatch.length() - 1);
        handlerEdits.add(new Edit(p.switchStart, p.switchEnd, dispatch.toString()));
        Member methodMember = memberOf(p, p.method);
        boolean mapImported = p.cu.getImports().stream().anyMatch(i -> !i.isStatic()
                && (i.getQualifiedIdentifier().toString().equals("java.util.Map") || i.getQualifiedIdentifier().toString().equals("java.util.*")));
        String map = mapImported ? "Map" : "java.util.Map";
        StringBuilder table = new StringBuilder();
        table.append("    /**\n     * Each action of ").append(spec.method).append(" and the method that answers it, in its group (CLASS-SPLIT.md, stage 3);\n")
             .append("     * an action that is not here gets the default's answer.\n     */\n");
        table.append("    static final ").append(map).append("<String, ").append(spec.action).append("> ACTIONS = ").append(map).append(".ofEntries(\n");
        List<String> entries = new ArrayList<>();
        for (Unit u : p.units) for (String l : u.labels) entries.add("            " + map + ".entry(\"" + l + "\", " + u.group.simple() + "::" + u.methodName() + ")");
        table.append(String.join(",\n", entries)).append(");\n\n");
        handlerEdits.add(new Edit(methodMember.regionStart, methodMember.regionStart, "\n" + table.toString().stripTrailing() + "\n"));
        String handler = apply(p.text, 0, p.text.length(), handlerEdits);
        Set<String> groupImports = new TreeSet<>();
        for (Group g : spec.groups) if (!g.pkg().equals(p.pkg)) groupImports.add(g.qualified);
        if (!groupImports.isEmpty()) {
            int at = handler.indexOf("\nimport ");
            handler = handler.substring(0, at + 1) + importBlock(groupImports) + handler.substring(at + 1);
        }
        out.put(p.file, handler);
        writeOthers(a, p, out);
        return out;
    }

    /**
     * Mode members: each group's class with the members it takes (its fields first, then the rest in their order), the
     * handler without them, the other files with the new class's name where they used a moved member.
     */
    static Map<String, String> writeMembers(Analysis a, Plan p, List<Edit> edits, Map<String, String> out) {
        Spec spec = p.spec;
        for (Group g : spec.groups) {
            boolean away = !g.pkg().equals(p.pkg);
            boolean pub = away || p.members.values().stream().anyMatch(m -> m.to == g && m.access == 2);
            List<int[]> ranges = new ArrayList<>();
            StringBuilder body = new StringBuilder();
            for (Member m : p.members.values())
                if (m.to == g && m.tree instanceof VariableTree) { body.append(apply(p.text, m.regionStart, m.regionEnd, edits)); ranges.add(new int[]{m.regionStart, m.regionEnd}); }
            for (Member m : p.members.values())
                if (m.to == g && (m.tree instanceof MethodTree || m.tree instanceof ClassTree)) {
                    body.append(body.length() > 0 && !body.toString().endsWith("\n\n") ? "\n" : "");
                    String region = apply(p.text, m.regionStart, m.regionEnd, edits);
                    body.append(region.startsWith("\n") ? region.substring(1) : region);
                    ranges.add(new int[]{m.regionStart, m.regionEnd});
                }
            Set<String> extra = new TreeSet<>();
            if (away) extra.add(p.pkg + "." + p.simple);
            String imports = importBlock(importsFor(a, p, g.pkg(), ranges, extra));
            String head = spec.owner == null ? "    private " + g.simple() + "() {}\n\n"
                    : "    private final " + p.simple + " " + spec.owner + ";\n\n    " + g.simple() + "(" + p.simple + " " + spec.owner + ") {\n        this."
                      + spec.owner + " = " + spec.owner + ";\n    }\n\n";
            String made = spec.owner == null ? "" : " Made with it, which it holds in " + spec.owner + "; it holds this in "
                    + g.field + ".";
            String text = "package " + g.pkg() + ";\n\n" + imports + (imports.isEmpty() ? "" : "\n")
                    + "/**\n * " + wrap(g.doc, " * ") + "\n *\n * <p>" + wrap("Split out of {@link " + (away ? p.pkg + "." : "") + p.simple
                    + "} (CLASS-SPLIT.md, stage " + spec.stage + ")." + made, " * ") + "\n */\n"
                    + (pub ? "public " : "") + "final class " + g.simple() + " {\n\n" + head
                    + body.toString().stripTrailing() + "\n}\n";
            out.put(g.file(), text);
        }
        List<Edit> handlerEdits = new ArrayList<>();
        for (Edit e : edits) {
            boolean moved = false;
            for (Member m : p.members.values()) if (m.to != null && e.start() >= m.regionStart && e.end() <= m.regionEnd) moved = true;
            if (!moved) handlerEdits.add(e);
        }
        for (Member m : p.members.values()) if (m.to != null) handlerEdits.add(new Edit(m.regionStart, m.regionEnd, ""));
        if (spec.owner != null) {
            // the groups' fields, before the handler's first instance field: an initializer there may call a moved method.
            // A handler without instance fields (stage 4b, Fail2banManager: only constants) has no initializer that
            // could run before them (an instance initializer block is refused above): they go before its first
            // instance member that stays.
            int at = -1;
            for (Member m : p.members.values())
                if (m.tree instanceof VariableTree && !m.element.getModifiers().contains(Modifier.STATIC)) { at = m.regionStart; break; }
            if (at < 0)
                for (Member m : p.members.values())
                    if (m.to == null && !m.element.getModifiers().contains(Modifier.STATIC)) { at = m.regionStart; break; }
            if (at < 0) throw new IllegalStateException("mode owner: " + p.simple + " has no instance member to put the groups' fields before");
            StringBuilder f = new StringBuilder("    // The groups split out of this class (CLASS-SPLIT.md, stage " + spec.stage + "), each made with it\n");
            // public where code in another package reaches a moved method through it (stage 4b: Fail2banManager's parts,
            // used by the handlers of webserver), as the group's class is
            for (Group g : spec.groups) {
                boolean reached = p.members.values().stream().anyMatch(m -> m.to == g && m.access == 2);
                f.append(reached ? "    public final " : "    final ").append(g.simple()).append(' ').append(g.field)
                        .append(" = new ").append(g.simple()).append("(this);\n");
            }
            handlerEdits.add(new Edit(at, at, f.append('\n').toString()));
        }
        String handler = apply(p.text, 0, p.text.length(), handlerEdits);
        Set<String> groupImports = new TreeSet<>();
        for (Group g : spec.groups) if (!g.pkg().equals(p.pkg)) groupImports.add(g.qualified);
        if (!groupImports.isEmpty()) {
            int at = handler.indexOf("\nimport ");
            handler = handler.substring(0, at + 1) + importBlock(groupImports) + handler.substring(at + 1);
        }
        out.put(p.file, handler);
        writeOthers(a, p, out);
        return out;
    }

    /** The other files: the declarations code in another package now uses made public; mode members' new names. */
    static void writeOthers(Analysis a, Plan p, Map<String, String> out) {
        // the declarations of the package's other classes that code in another package now uses: public
        Map<String, List<Edit>> other = new TreeMap<>();
        for (Map.Entry<String, List<Edit>> f : p.outside.entrySet()) other.computeIfAbsent(f.getKey(), k -> new ArrayList<>()).addAll(f.getValue());
        for (Element e : p.widen) {
            TreePath path = a.trees.getPath(e);
            CompilationUnitTree cu = path.getCompilationUnit();
            String text = a.sources.get(a.file(cu));
            Tree t = path.getLeaf();
            com.sun.source.tree.ModifiersTree mods = t instanceof MethodTree mt ? mt.getModifiers() : t instanceof VariableTree vt ? vt.getModifiers()
                    : ((ClassTree) t).getModifiers();
            int ms = a.start(cu, mods), me = a.end(cu, mods);
            Set<Modifier> has = e.getModifiers();
            List<Edit> fe = other.computeIfAbsent(a.file(cu), k -> new ArrayList<>());
            if (has.contains(Modifier.PRIVATE) || has.contains(Modifier.PROTECTED)) {
                String word = has.contains(Modifier.PRIVATE) ? "private" : "protected";
                int w = text.indexOf(word, ms);
                fe.add(new Edit(w, w + word.length(), "public"));
            } else {
                int at = ms >= 0 && me > ms ? ms + firstWord(text.substring(ms, me)) : -1;
                if (at < 0 || at >= me) at = a.start(cu, t instanceof MethodTree mt ? (mt.getReturnType() != null ? mt.getReturnType() : mt)
                        : t instanceof VariableTree vt ? vt.getType() : t);
                if (t instanceof ClassTree) at = text.indexOf("class ", ms >= 0 ? ms : a.start(cu, t));
                fe.add(new Edit(at, at, "public "));
            }
        }
        for (Map.Entry<String, List<Edit>> f : other.entrySet()) {
            if (out.containsKey(f.getKey())) throw new IllegalStateException("a widening in a file the split writes: " + f.getKey());
            String text = a.sources.get(f.getKey());
            out.put(f.getKey(), apply(text, 0, text.length(), f.getValue()));
        }
    }

    static String wrap(String text, String prefix) {
        StringBuilder b = new StringBuilder();
        int col = 0;
        for (String w : text.split("\\s+")) {
            if (col > 0 && col + 1 + w.length() > 113) { b.append('\n').append(prefix); col = 0; }
            if (col > 0) { b.append(' '); col++; }
            b.append(w);
            col += w.length();
        }
        return b.toString();
    }

    // ===================== the check =====================

    static int failures = 0;

    /** Mode owner, while the check runs: the spec, whose owner and groups' fields piece() leaves out. */
    static Spec ownerSpec;

    static void ok(String what, boolean good, String detail) {
        System.out.println((good ? "  OK     " : "  FAILED ") + what + (good || detail == null || detail.isEmpty() ? "" : "\n           " + detail));
        if (!good) failures++;
    }

    /** A piece of code, as the check sees it: its lines without indentation, and its names in order. */
    record Piece(List<String> lines, List<String> names) {}

    /**
     * A piece read from a file of an analysis: the text between from and to, with the class names written in front of
     * the handler's members removed (they are what the split adds or moves), the return of the answer written as the
     * break it was (`answer` null: none), the given ranges left out; and the names used in it, each with its
     * declaration (the moved members' keys mapped to their new ones when `map` is given).
     */
    static Piece piece(Analysis a, CompilationUnitTree cu, int from, int to, Set<String> splitClasses, String answer,
                       List<int[]> skip, java.util.function.Function<String, String> map) {
        String text = a.sources.get(a.file(cu));
        List<Edit> edits = new ArrayList<>();
        List<String> names = new ArrayList<>();
        for (int[] r : skip) edits.add(new Edit(r[0], r[1], ""));
        new TreePathScanner<Void, Void>() {
            boolean in(Tree t) {
                int s = a.start(cu, t);
                if (s < from || s >= to) return false;
                // a tree without an end is not in the text (the type javac writes for a "var"): nothing to compare
                if (a.end(cu, t) < 0) return false;
                for (int[] r : skip) if (s >= r[0] && s < r[1]) return false;
                return true;
            }
            boolean splitClass(TreePath path) {
                Element e = a.trees.getElement(path);
                return e instanceof TypeElement t && splitClasses.contains(t.getQualifiedName().toString());
            }
            boolean splitMember(TreePath path) {
                Element e = a.trees.getElement(path);
                return e != null && e.getEnclosingElement() instanceof TypeElement t && splitClasses.contains(t.getQualifiedName().toString())
                        && (e.getKind() == ElementKind.FIELD || e.getKind() == ElementKind.METHOD || e instanceof TypeElement);
            }
            void name(String n, TreePath path) {
                String k = key(a.trees.getElement(path), a.elements);
                names.add(n + "=" + (map != null ? map.apply(k) : k));
            }
            /** Mode owner: the groups' owner field (a field of a group named like the spec's owner). */
            boolean ownerField(TreePath path) {
                if (ownerSpec == null) return false;
                Element e = a.trees.getElement(path);
                return e != null && e.getKind() == ElementKind.FIELD && e.getSimpleName().contentEquals(ownerSpec.owner)
                        && e.getEnclosingElement() instanceof TypeElement t && !t.getQualifiedName().contentEquals(ownerSpec.cls)
                        && splitClasses.contains(t.getQualifiedName().toString());
            }
            /** Mode owner: a group's field in the handler. */
            boolean groupField(TreePath path) {
                if (ownerSpec == null) return false;
                Element e = a.trees.getElement(path);
                if (e == null || e.getKind() != ElementKind.FIELD || !(e.getEnclosingElement() instanceof TypeElement t)
                        || !t.getQualifiedName().contentEquals(ownerSpec.cls)) return false;
                for (Group g : ownerSpec.groups) if (g.field.contentEquals(e.getSimpleName())) return true;
                return false;
            }
            boolean isThis(ExpressionTree q) { return q instanceof IdentifierTree id && id.getName().contentEquals("this"); }
            /**
             * Mode owner: the length of what is in front of a handler's or group's member and goes when compared: "this.",
             * the owner field, a group's field (with the owner field or this before it). -1: nothing to leave out; -2: only
             * ".field" after another expression, which stays.
             */
            int ownerQualifier(TreePath sel, ExpressionTree q) {
                if (ownerSpec == null || !splitMember(sel)) return -1;
                TreePath qp = new TreePath(sel, q);
                if (isThis(q) || ownerField(qp)) return 0;
                if (groupField(qp)) {
                    if (q instanceof IdentifierTree) return 0;
                    if (q instanceof MemberSelectTree ms) {
                        ExpressionTree inner = ms.getExpression();
                        return isThis(inner) || ownerField(new TreePath(qp, inner)) ? 0 : -2;
                    }
                }
                return -1;
            }
            @Override public Void visitIdentifier(IdentifierTree node, Void v) {
                if (in(node) && ownerSpec != null && (node.getName().contentEquals("this") || ownerField(getCurrentPath()))) {
                    // the handler's this, written as the owner field in a group: compared as "this"
                    if (!node.getName().contentEquals("this")) edits.add(new Edit(a.start(cu, node), a.end(cu, node), "this"));
                    names.add("this=<this>");
                    return null;
                }
                if (in(node)) name(node.getName().toString(), getCurrentPath());
                return super.visitIdentifier(node, v);
            }
            @Override public Void visitMemberSelect(MemberSelectTree node, Void v) {
                if (in(node) && a.end(cu, node) >= 0) {
                    int oq = ownerQualifier(getCurrentPath(), node.getExpression());
                    int id = a.end(cu, node) - node.getIdentifier().length();
                    if (oq == 0) {
                        edits.add(new Edit(a.start(cu, node.getExpression()), id, ""));
                        name(node.getIdentifier().toString(), getCurrentPath());
                        return null;
                    }
                    if (oq == -2) {
                        MemberSelectTree ms = (MemberSelectTree) node.getExpression();
                        edits.add(new Edit(a.end(cu, ms) - ms.getIdentifier().length(), id, ""));
                        // the member's name first, then what is in front, as below and in the file before (stage 4b, the
                        // first "srv.g.m": server.fail2banManager.settings.addIgnoreIp); and scan(TreePath) leaves the
                        // scanner without a current path when it returns: nothing reads it after
                        name(node.getIdentifier().toString(), getCurrentPath());
                        scan(new TreePath(new TreePath(getCurrentPath(), ms), ms.getExpression()), v);
                        return null;
                    }
                }
                // (a tree javac wrote itself, as an implicit lambda parameter's type, has no end: it is not text)
                if (in(node) && a.end(cu, node) >= 0 && splitMember(getCurrentPath()) && splitClass(new TreePath(getCurrentPath(), node.getExpression()))) {
                    // the class's name, simple or in full
                    int qs = a.start(cu, node.getExpression()), qe = a.end(cu, node) - node.getIdentifier().length();
                    if (qe < qs) throw new IllegalStateException("a qualifier without positions: " + node + " (" + node.getExpression().getKind() + ", "
                            + a.trees.getElement(new TreePath(getCurrentPath(), node.getExpression())) + ") at " + qs + ".." + a.end(cu, node));
                    edits.add(new Edit(qs, qe, ""));
                    name(node.getIdentifier().toString(), getCurrentPath());
                    return null;
                }
                if (in(node)) name(node.getIdentifier().toString(), getCurrentPath());
                return super.visitMemberSelect(node, v);
            }
            @Override public Void visitMemberReference(MemberReferenceTree node, Void v) {
                ExpressionTree q = node.getQualifierExpression();
                if (in(node) && a.end(cu, q) >= 0) {
                    int oq = ownerQualifier(getCurrentPath(), q);
                    if (oq == 0) {
                        edits.add(new Edit(a.start(cu, q), a.end(cu, q), ""));
                        name(node.getName().toString(), getCurrentPath());
                        return null;
                    }
                    if (oq == -2) {
                        MemberSelectTree ms = (MemberSelectTree) q;
                        edits.add(new Edit(a.end(cu, ms.getExpression()), a.end(cu, ms), ""));
                        name(node.getName().toString(), getCurrentPath());   // first, as in visitMemberSelect
                        scan(new TreePath(new TreePath(getCurrentPath(), ms), ms.getExpression()), v);
                        return null;
                    }
                }
                if (in(node) && a.end(cu, q) >= 0 && splitMember(getCurrentPath())
                        && (splitClass(new TreePath(getCurrentPath(), q)) || q instanceof IdentifierTree id && id.getName().contentEquals("this"))) {
                    edits.add(new Edit(a.start(cu, q), a.end(cu, q), ""));
                    name(node.getName().toString(), getCurrentPath());
                    return null;
                }
                if (in(node)) name(node.getName().toString(), getCurrentPath());
                return super.visitMemberReference(node, v);
            }
            @Override public Void visitReturn(ReturnTree node, Void v) {
                // only where a break that left the switch could have been: not inside a loop or another switch
                if (answer != null && in(node) && node.getExpression() instanceof IdentifierTree id && id.getName().contentEquals(answer)
                        && !insideLambdaOrClassUpTo(getCurrentPath()) && !insideLoopOrSwitch(getCurrentPath())) {
                    edits.add(new Edit(a.start(cu, node), a.end(cu, node), "break;"));
                    return null;
                }
                return super.visitReturn(node, v);
            }
        }.scan(cu, null);
        // the doc comments inside: a class of the split in front of a reference left out, what it names compared
        for (DocRef r : docRefs(a, new TreePath(cu))) {
            if (r.start() < from || r.start() >= to) continue;
            boolean skipped = false;
            for (int[] sk : skip) if (r.start() >= sk[0] && r.start() < sk[1]) skipped = true;
            if (skipped) continue;
            if (namesSplitClass(r.qualifier(), splitClasses)) edits.add(new Edit(r.start(), r.qualifierEnd(), ""));
            String k = key(r.element(), a.elements);
            names.add("doc " + r.signature().substring(r.qualifierEnd() - r.start()) + "=" + (map != null ? map.apply(k) : k));
        }
        String t = apply(text, from, to, edits);
        List<String> lines = new ArrayList<>();
        for (String l : t.split("\n")) if (!l.isBlank()) lines.add(l.strip());
        return new Piece(lines, names);
    }

    static boolean insideLoopOrSwitch(TreePath path) {
        for (TreePath x = path.getParentPath(); x != null && !(x.getLeaf() instanceof MethodTree); x = x.getParentPath()) {
            Tree t = x.getLeaf();
            if (t instanceof ForLoopTree || t instanceof EnhancedForLoopTree || t instanceof WhileLoopTree || t instanceof DoWhileLoopTree
                    || t instanceof SwitchTree) return true;
        }
        return false;
    }

    static boolean insideLambdaOrClassUpTo(TreePath path) {
        for (TreePath x = path.getParentPath(); x != null; x = x.getParentPath()) {
            if (x.getLeaf() instanceof MethodTree) return false;
            if (x.getLeaf() instanceof LambdaExpressionTree || x.getLeaf() instanceof ClassTree) return true;
        }
        return false;
    }

    /** The first difference of two lists, said in a line; empty if none. */
    static String diff(List<String> a, List<String> b) {
        int n = Math.min(a.size(), b.size());
        for (int i = 0; i < n; i++) if (!a.get(i).equals(b.get(i))) return "line " + (i + 1) + ": before \"" + a.get(i) + "\", now \"" + b.get(i) + "\"";
        return a.size() == b.size() ? "" : "before " + a.size() + " lines, now " + b.size();
    }

    /** The modifiers of a member as text ranges to leave out when comparing (they may change). */
    static int[] modifiersRange(Analysis a, CompilationUnitTree cu, Tree member) {
        Tree mods = member instanceof MethodTree mt ? mt.getModifiers() : ((VariableTree) member).getModifiers();
        int ms = a.start(cu, mods), me = a.end(cu, mods);
        int type = a.start(cu, member instanceof MethodTree mt ? (mt.getReturnType() != null ? mt.getReturnType() : mt) : ((VariableTree) member).getType());
        if (ms < 0 || me <= ms) return new int[]{type, type};
        // only the words, not the annotations or comments before them
        String text = a.sources.get(a.file(cu)).substring(ms, type);
        int first = ms + firstWord(text);
        return new int[]{first, type};
    }

    /** The modifier words of any declaration (method, field, class): the range to leave out. */
    static int[] modifiersRangeAny(Analysis a, CompilationUnitTree cu, Tree t) {
        if (t instanceof MethodTree || t instanceof VariableTree) return modifiersRange(a, cu, t);
        ClassTree c = (ClassTree) t;
        String text = a.sources.get(a.file(cu));
        int ms = a.start(cu, c.getModifiers());
        int kw = text.indexOf(c.getKind() == Tree.Kind.INTERFACE ? "interface " : c.getKind() == Tree.Kind.RECORD ? "record " : c.getKind() == Tree.Kind.ENUM ? "enum " : "class ",
                ms >= 0 ? ms : a.start(cu, c));
        int from = ms >= 0 ? ms + firstWord(text.substring(ms, kw)) : kw;
        return new int[]{Math.min(from, kw), kw};
    }

    static String without(String text, List<int[]> ranges) {
        List<int[]> rs = new ArrayList<>(ranges);
        rs.sort(Comparator.comparingInt((int[] r) -> r[0]).reversed());
        StringBuilder b = new StringBuilder(text);
        for (int[] r : rs) b.delete(r[0], r[1]);
        return b.toString();
    }

    /** Mode owner: a group's constructor is "G(H owner) { this.owner = owner; }" and nothing else. */
    static boolean ownerConstructor(Analysis after, Element e, String owner) {
        if (!(after.trees.getPath(e).getLeaf() instanceof MethodTree mt) || !e.getModifiers().isEmpty()) return false;
        if (!mt.getParameters().get(0).getName().contentEquals(owner) || mt.getBody() == null) return false;
        List<StatementTree> body = new ArrayList<>(mt.getBody().getStatements());
        // javac writes the implicit "super();" in front of the body itself
        if (!body.isEmpty() && body.get(0) instanceof ExpressionStatementTree first && first.getExpression() instanceof MethodInvocationTree mi
                && mi.getArguments().isEmpty() && mi.getMethodSelect() instanceof IdentifierTree sup && sup.getName().contentEquals("super"))
            body.remove(0);
        return body.size() == 1 && body.get(0) instanceof ExpressionStatementTree es && es.getExpression() instanceof AssignmentTree as
                && as.getVariable() instanceof MemberSelectTree ms && ms.getExpression() instanceof IdentifierTree t
                && t.getName().contentEquals("this") && ms.getIdentifier().contentEquals(owner)
                && as.getExpression() instanceof IdentifierTree v && v.getName().contentEquals(owner);
    }

    /** Mode owner: the handler's field of a group is "[public] final G g = new G(this);" and nothing else. */
    static boolean groupFieldMade(Analysis after, Element e, Group g) {
        TreePath path = after.trees.getPath(e);
        Set<Modifier> mods = e.getModifiers();
        if (!(path.getLeaf() instanceof VariableTree vt) || !(mods.equals(Set.of(Modifier.FINAL)) || mods.equals(Set.of(Modifier.PUBLIC, Modifier.FINAL))))
            return false;
        if (!(vt.getInitializer() instanceof NewClassTree nc) || nc.getClassBody() != null || nc.getEnclosingExpression() != null
                || nc.getArguments().size() != 1 || !(nc.getArguments().get(0) instanceof IdentifierTree t) || !t.getName().contentEquals("this"))
            return false;
        Element made = after.trees.getElement(new TreePath(path, nc));
        return made != null && made.getEnclosingElement() instanceof TypeElement te && te.getQualifiedName().contentEquals(g.qualified);
    }

    /** The same declaration in another analysis, by its key. */
    static Element findSame(Analysis after, Element e, Analysis before) {
        String k = key(e, before.elements);
        Element top = e;
        while (!(top instanceof TypeElement t && t.getEnclosingElement() instanceof PackageElement)) top = top.getEnclosingElement();
        TypeElement nt = after.elements.getTypeElement(((TypeElement) top).getQualifiedName());
        if (nt == null) return null;
        if (e == top) return nt;
        ArrayDeque<Element> todo = new ArrayDeque<>(nt.getEnclosedElements());
        while (!todo.isEmpty()) {
            Element x = todo.pop();
            if (key(x, after.elements).equals(k)) return x;
            todo.addAll(x.getEnclosedElements());
        }
        return null;
    }

    // Every modifier word of the language: with only some of them, a field left "volatile" alone after its "private"
    // was taken away (stage 4l, SSLMailServer.mode) had no modifiers to leave out, and the check saw a change
    static int firstWord(String mods) {
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("(?<![\\w-])(public|protected|private|static|final"
                + "|synchronized|abstract|volatile|transient|native|strictfp|default|sealed|non-sealed)(?![\\w-])").matcher(mods);
        return m.find() ? m.start() : mods.length();
    }

    static int check(Analysis before, Plan p, Analysis after) {
        failures = 0;
        Spec spec = p.spec;
        ownerSpec = spec.owner != null ? spec : null;
        Elements el = after.elements;
        System.out.println("\n== The check of " + spec.cls + " split into " + spec.groups.size() + " groups ==");
        ok("it compiles (src/main/java and tests together)", true, null);
        Set<String> splitClasses = new TreeSet<>();
        splitClasses.add(spec.cls);
        for (Group g : spec.groups) splitClasses.add(g.qualified);

        TypeElement handler = el.getTypeElement(spec.cls);
        TreePath handlerPath = after.trees.getPath(handler);
        CompilationUnitTree hcu = handlerPath.getCompilationUnit();
        ClassTree htree = (ClassTree) handlerPath.getLeaf();

        if (!spec.members) {
        // ---- the table ----
        Map<String, String> expected = new TreeMap<>(), table = new TreeMap<>();
        for (Unit u : p.units) for (String l : u.labels) expected.put(l, u.group.qualified + "#" + u.methodName());
        VariableTree actions = null;
        for (Tree m : htree.getMembers()) if (m instanceof VariableTree v && v.getName().contentEquals("ACTIONS")) actions = v;
        if (actions == null) ok("the handler has the table ACTIONS", false, null);
        else {
            List<String> malformed = new ArrayList<>();
            new TreePathScanner<Void, Void>() {
                @Override public Void visitMethodInvocation(MethodInvocationTree node, Void v) {
                    String called = node.getMethodSelect().toString();
                    if (called.endsWith("entry")) {
                        if (node.getArguments().size() != 2 || !(node.getArguments().get(0) instanceof LiteralTree lit)
                                || !(node.getArguments().get(1) instanceof MemberReferenceTree ref)) {
                            malformed.add(node.toString());
                            return null;
                        }
                        Element target = after.trees.getElement(new TreePath(getCurrentPath(), ref));
                        String where = target == null ? "?" : ((TypeElement) target.getEnclosingElement()).getQualifiedName() + "#" + target.getSimpleName();
                        if (table.put(String.valueOf(lit.getValue()), where) != null) malformed.add("twice: " + lit.getValue());
                        return null;
                    }
                    return super.visitMethodInvocation(node, v);
                }
            }.scan(new TreePath(handlerPath, actions), null);
            ok("the table: " + table.size() + " actions, each to the method made from its case (" + expected.size() + " in the switch)",
                    table.equals(expected) && malformed.isEmpty(), tableDiff(expected, table) + (malformed.isEmpty() ? "" : " malformed " + malformed));
        }

        // ---- each case's method ----
        Map<String, Element> methodsByName = new HashMap<>();
        for (Group g : spec.groups) {
            TypeElement gt = el.getTypeElement(g.qualified);
            if (gt == null) { ok("the group " + g.qualified + " exists", false, null); continue; }
            for (Element e : gt.getEnclosedElements()) if (e.getKind() == ElementKind.METHOD) methodsByName.put(g.qualified + "#" + e.getSimpleName(), e);
        }
        int casesSame = 0;
        Set<String> carriedNames = new LinkedHashSet<>(carried(p));
        for (Unit u : p.units) {
            String where = u.group.qualified + "#" + u.methodName();
            Element m = methodsByName.get(where);
            if (m == null) { ok("the method of " + u.labels + ": " + where, false, "missing"); continue; }
            TreePath mp = after.trees.getPath(m);
            MethodTree mt = (MethodTree) mp.getLeaf();
            CompilationUnitTree gcu = mp.getCompilationUnit();
            // what the tool adds at the start: the variables from the call, the answer's declaration
            List<int[]> skip = new ArrayList<>();
            List<? extends StatementTree> sts = mt.getBody().getStatements();
            int i = 0;
            String answerDecl = declText(p, before, p.locals.get(spec.answer));
            for (; i < sts.size(); i++) {
                StatementTree st = sts.get(i);
                String t = after.sources.get(after.file(gcu)).substring(after.start(gcu, st), after.end(gcu, st));
                boolean fromCall = st instanceof VariableTree v && carriedNames.contains(v.getName().toString())
                        && t.endsWith(" = call." + v.getName() + "();");
                if (fromCall || t.equals(answerDecl)) skip.add(new int[]{after.start(gcu, st), after.end(gcu, st)});
                else break;
            }
            int bodyFrom = after.start(gcu, mt.getBody()) + 1, bodyTo = after.end(gcu, mt.getBody()) - 1;
            Piece now = piece(after, gcu, bodyFrom, bodyTo, splitClasses, spec.answer, skip, null);
            List<int[]> braces = u.braceOpen < 0 ? List.of() : List.of(new int[]{u.braceOpen, u.braceOpen + 1}, new int[]{u.braceClose, u.braceClose + 1});
            Piece old = piece(before, p.cu, u.textStart, u.textEnd, splitClasses, null, braces, p::mapKey);
            String d = diff(old.lines(), now.lines());
            String dn = diff(old.names(), now.names());
            if (d.isEmpty() && dn.isEmpty()) casesSame++;
            else ok("case " + u.labels + " -> " + where + ": the same text and names", false, d.isEmpty() ? "names: " + dn : d);
        }
        ok(casesSame + " of " + p.units.size() + " cases: the method's text is the case's, and every name the same declaration", casesSame == p.units.size(), null);
        } else {
            for (Group g : spec.groups) if (el.getTypeElement(g.qualified) == null) ok("the group " + g.qualified + " exists", false, null);
            // each member a group names is in it
            List<String> misplaced = new ArrayList<>();
            for (Member m : p.members.values()) if (m.root != null && m.to != m.root) misplaced.add(m.name);
            ok("each member a group names goes to it", misplaced.isEmpty(), "not: " + misplaced);
        }

        // ---- each member: moved or staying, the same text (modifiers and class names apart) and names ----
        int same = 0, total = 0;
        Map<String, Element> newMembers = new HashMap<>();
        for (String c : splitClasses) {
            TypeElement t = el.getTypeElement(c);
            if (t == null) continue;
            for (Element e : t.getEnclosedElements()) newMembers.put(key(e, el), e);
        }
        Member methodMember = p.method == null ? null : memberOf(p, p.method);
        for (Member m : p.members.values()) {
            total++;
            String oldKey = key(m.element, before.elements);
            String newKey = p.mapKey(oldKey);
            Element e = newMembers.get(newKey);
            if (e == null) { ok(m.name + " is in " + newKey, false, "missing"); continue; }
            TreePath np = after.trees.getPath(e);
            CompilationUnitTree ncu = np.getCompilationUnit();
            List<int[]> oldSkip = new ArrayList<>(List.of(modifiersRangeAny(before, p.cu, m.tree)));
            List<int[]> newSkip = new ArrayList<>(List.of(modifiersRangeAny(after, ncu, np.getLeaf())));
            int of = before.start(p.cu, m.tree), ot = before.end(p.cu, m.tree);
            int nf = after.start(ncu, np.getLeaf()), nt = after.end(ncu, np.getLeaf());
            if (m == methodMember) {
                // the switch's method: the switch is now the call of the table; the rest the same
                oldSkip.add(new int[]{p.switchStart, p.switchEnd});
                int[] disp = dispatchRange(after, ncu, (MethodTree) np.getLeaf(), spec);
                if (disp == null) { ok(m.name + ": the call of the table where the switch was", false, null); continue; }
                newSkip.add(disp);
                if (p.defaultUnit != null) {
                    Unit d = p.defaultUnit;
                    StatementTree last = d.statements.get(d.statements.size() - 1);
                    int dEnd = last instanceof BreakTree ? before.start(p.cu, last) : d.textEnd;
                    Piece oldD = piece(before, p.cu, d.textStart, dEnd, splitClasses, null, List.of(), p::mapKey);
                    Piece newD = piece(after, ncu, disp[2], disp[3], splitClasses, null, List.of(), null);
                    String dd = diff(oldD.lines(), newD.lines()) + diff(oldD.names(), newD.names());
                    ok("the default case: the same text where the switch was", dd.isEmpty(), dd);
                }
            }
            Piece old, now;
            try {
                old = piece(before, p.cu, of, ot, splitClasses, null, oldSkip, p::mapKey);
                now = piece(after, ncu, nf, nt, splitClasses, null, newSkip, null);
            } catch (RuntimeException ex) {
                throw new IllegalStateException("comparing " + m.name + ": " + ex.getMessage(), ex);
            }
            String d = diff(old.lines(), now.lines()), dn = diff(old.names(), now.names());
            if (d.isEmpty() && dn.isEmpty()) same++;
            else ok(m.name + " (" + (m.to == null ? "stays" : "to " + m.to.simple()) + "): the same text and names", false, d.isEmpty() ? "names: " + dn : d);
            // the comments right before it came along, as they were (a class of the split in front of a doc
            // reference apart), and each reference of its doc comment names the same declaration
            List<DocRef> oldRefs = docRefsOf(before, new TreePath(p.classPath, m.tree)), newRefs = docRefsOf(after, np);
            String oc = withoutSplitQualifiers(before.sources.get(p.file), m.regionStart, of, oldRefs, splitClasses).strip();
            String nall = withoutSplitQualifiers(after.sources.get(after.file(ncu)), 0, nf, newRefs, splitClasses);
            if (!oc.isEmpty() && !nall.stripTrailing().endsWith(oc))
                ok(m.name + ": its comment came with it", false, "before: " + oc.lines().reduce((x, y) -> y).orElse(""));
            List<String> oldNames = new ArrayList<>(), newNames = new ArrayList<>();
            for (DocRef r : oldRefs) oldNames.add(p.mapKey(key(r.element(), before.elements)));
            for (DocRef r : newRefs) newNames.add(key(r.element(), after.elements));
            if (!oldNames.equals(newNames)) ok(m.name + ": its doc comment names the same declarations", false, diff(oldNames, newNames));
        }
        ok(same + " of " + total + " members of the handler: where the plan says, the same text and names", same == total, null);

        // ---- nothing else in the new classes: each member is one of before, an action's method, the table, or a
        // group's private constructor (what the compiler adds by itself apart) ----
        Set<String> accounted = new HashSet<>();
        for (Member m : p.members.values()) accounted.add(p.mapKey(key(m.element, before.elements)));
        List<String> extra = new ArrayList<>();
        for (String c : splitClasses) {
            TypeElement t = el.getTypeElement(c);
            if (t == null) continue;
            boolean isHandler = c.equals(spec.cls);
            for (Element e : t.getEnclosedElements()) {
                if (el.getOrigin(e) != Elements.Origin.EXPLICIT || accounted.contains(key(e, el))) continue;
                String n = e.getSimpleName().toString();
                boolean action = false;
                for (Unit u : p.units)
                    if (u.group != null && u.group.qualified.equals(c) && u.methodName().equals(n) && e.getKind() == ElementKind.METHOD) action = true;
                boolean theTable = isHandler && n.equals("ACTIONS") && e.getKind() == ElementKind.FIELD;
                boolean constructor = !isHandler && e.getKind() == ElementKind.CONSTRUCTOR && e.getModifiers().contains(Modifier.PRIVATE)
                        && ((ExecutableElement) e).getParameters().isEmpty();
                // mode owner: a group's constructor taking the handler, its owner field, the handler's field of a group
                // (stage 4b: by their text too, not only by name and type: "new G(null)" in the handler passed)
                boolean ownerParts = false;
                if (spec.owner != null) {
                    if (!isHandler && e.getKind() == ElementKind.CONSTRUCTOR && ((ExecutableElement) e).getParameters().size() == 1
                            && ((ExecutableElement) e).getParameters().get(0).asType().toString().equals(spec.cls))
                        ownerParts = ownerConstructor(after, e, spec.owner);
                    if (!isHandler && e.getKind() == ElementKind.FIELD && n.equals(spec.owner) && e.asType().toString().equals(spec.cls))
                        ownerParts = after.trees.getPath(e).getLeaf() instanceof VariableTree vt && vt.getInitializer() == null
                                && e.getModifiers().equals(Set.of(Modifier.PRIVATE, Modifier.FINAL));
                    if (isHandler && e.getKind() == ElementKind.FIELD)
                        for (Group g : spec.groups)
                            if (g.field.equals(n) && e.asType().toString().equals(g.qualified)) ownerParts = groupFieldMade(after, e, g);
                }
                if (!action && !theTable && !constructor && !ownerParts) extra.add(t.getSimpleName() + "." + n);
            }
        }
        ok("nothing else in the handler and its groups", extra.isEmpty(), "not from before: " + extra);

        // ---- the other files ----
        List<String> changed = new ArrayList<>();
        Map<String, List<int[]>> oldWidened = new HashMap<>(), newWidened = new HashMap<>();
        for (Element e : p.widen) {
            TreePath op = before.trees.getPath(e);
            String f = before.file(op.getCompilationUnit());
            oldWidened.computeIfAbsent(f, k -> new ArrayList<>()).add(modifiersRangeAny(before, op.getCompilationUnit(), op.getLeaf()));
            Element ne = findSame(after, e, before);
            if (ne == null) { ok(e + ": still there", false, null); continue; }
            TreePath np = after.trees.getPath(ne);
            newWidened.computeIfAbsent(f, k -> new ArrayList<>()).add(modifiersRangeAny(after, np.getCompilationUnit(), np.getLeaf()));
            if (!ne.getModifiers().contains(Modifier.PUBLIC)) ok(e + ": public for the code moved to another package", false, null);
        }
        int renamedSame = 0;
        for (Map.Entry<String, String> f : before.sources.entrySet()) {
            if (f.getKey().equals(p.file)) continue;
            String now = after.sources.get(f.getKey());
            if (now == null) { changed.add(f.getKey()); continue; }
            if (p.outside.containsKey(f.getKey())) {
                // mode members: a file that used a moved member through the handler: the same text with the split
                // classes' names in front left out (and widened modifiers), every name the same declaration
                CompilationUnitTree ocu = before.unitOf.get(f.getKey()), ncu = after.unitOf.get(f.getKey());
                List<int[]> os = new ArrayList<>(oldWidened.getOrDefault(f.getKey(), List.of())), ns = new ArrayList<>(newWidened.getOrDefault(f.getKey(), List.of()));
                // its imports of the split classes apart (they follow the names it uses, which are compared)
                os.addAll(splitImports(before, ocu, splitClasses));
                ns.addAll(splitImports(after, ncu, splitClasses));
                Piece o = piece(before, ocu, 0, f.getValue().length(), splitClasses, null, os, p::mapKey);
                Piece n = piece(after, ncu, 0, now.length(), splitClasses, null, ns, null);
                String d = diff(o.lines(), n.lines()), dn = diff(o.names(), n.names());
                if (d.isEmpty() && dn.isEmpty()) renamedSame++;
                else ok(f.getKey() + ": the same apart from the moved members' class", false, d.isEmpty() ? "names: " + dn : d);
                continue;
            }
            String o = f.getValue(), n = now;
            if (oldWidened.containsKey(f.getKey())) {
                o = without(o, oldWidened.get(f.getKey()));
                n = without(n, newWidened.getOrDefault(f.getKey(), List.of()));
            }
            if (!n.equals(o)) changed.add(f.getKey());
        }
        if (!p.widen.isEmpty()) System.out.println("  (made public for another package: " + p.widen.size() + ", their modifiers apart)");
        Set<String> added = new TreeSet<>(after.sources.keySet());
        added.removeAll(before.sources.keySet());
        Set<String> expectedAdded = new TreeSet<>();
        for (Group g : spec.groups) expectedAdded.add(g.file());
        String dir = "src/main/java/" + p.pkg.replace('.', '/') + "/";
        if (!spec.members) {
            expectedAdded.add(dir + spec.call + ".java");
            expectedAdded.add(dir + spec.action + ".java");
        }
        if (!p.outside.isEmpty())
            ok(renamedSame + " of " + p.outside.size() + " files that use a moved member: the same apart from its class's name", renamedSame == p.outside.size(), null);
        ok("the other files the same (" + (before.sources.size() - 1 - p.outside.size()) + ")", changed.isEmpty(), "changed: " + changed);
        ok(spec.members ? "the new files: the groups" : "the new files: the groups, the call and the action", added.equals(expectedAdded),
                "added " + added + ", expected " + expectedAdded);
        // A member reached by its name in a string, through reflection on the handler's class (getDeclaredMethod("x")):
        // the compiler does not tie the string to the member, so the check of the names cannot see it, and after the
        // split the member is not there. DaemoxCP Mail's stage 1, 13/12/2026: InstallPackagesTest looked for
        // directServices in UpdateManager, which had gone to PackageFamilies with familyOf; only the suite saw it.
        // The class is reached as Handler.class, as Class.forName("<the handler>"), or through a variable that holds
        // either: stage 4h, 15/12/2026, CommandTimeLimitTest kept Class.forName("...MtaStsSetup") in a variable and
        // looked for fromDig, gone to MtaStsDns, and this check, which knew only Handler.class, said OK.
        Set<String> movedNames = new TreeSet<>(), stayingNames = new TreeSet<>();
        for (Member m : p.members.values()) (m.to != null ? movedNames : stayingNames).add(m.name);
        movedNames.removeAll(stayingNames);
        Set<String> lookups = Set.of("getDeclaredMethod", "getMethod", "getDeclaredField", "getField");
        List<String> reflective = new ArrayList<>();
        for (CompilationUnitTree cu : after.units)
            new TreePathScanner<Void, Void>() {
                final Set<Element> holders = new HashSet<>();
                /** Whether an expression is the handler's class: Handler.class, Class.forName("..."), a variable holding it. */
                boolean handlerClass(ExpressionTree e, TreePath parent) {
                    TreePath at = new TreePath(parent, e);
                    if (e instanceof MemberSelectTree c && c.getIdentifier().contentEquals("class"))
                        return after.trees.getElement(new TreePath(at, c.getExpression())) instanceof TypeElement t
                                && t.getQualifiedName().contentEquals(p.spec.cls);
                    if (e instanceof MethodInvocationTree mi && mi.getMethodSelect() instanceof MemberSelectTree f
                            && f.getIdentifier().contentEquals("forName") && !mi.getArguments().isEmpty()
                            && mi.getArguments().get(0) instanceof LiteralTree lit)
                        return p.spec.cls.equals(lit.getValue());
                    if (e instanceof IdentifierTree) return holders.contains(after.trees.getElement(at));
                    return false;
                }
                @Override public Void visitVariable(VariableTree node, Void v) {
                    if (node.getInitializer() != null && handlerClass(node.getInitializer(), getCurrentPath()))
                        holders.add(after.trees.getElement(getCurrentPath()));
                    return super.visitVariable(node, v);
                }
                @Override public Void visitMethodInvocation(MethodInvocationTree node, Void v) {
                    if (node.getMethodSelect() instanceof MemberSelectTree ms && lookups.contains(ms.getIdentifier().toString())
                            && handlerClass(ms.getExpression(), new TreePath(getCurrentPath(), ms))
                            && !node.getArguments().isEmpty() && node.getArguments().get(0) instanceof LiteralTree lit
                            && lit.getValue() instanceof String name && movedNames.contains(name))
                        reflective.add(after.file(cu) + ": " + name);
                    return super.visitMethodInvocation(node, v);
                }
            }.scan(new TreePath(cu), null);
        ok("no moved member looked for by its name on " + p.simple + " (reflection)", reflective.isEmpty(), "looked for: " + reflective);
        System.out.println(failures == 0 ? "\nALL OK" : "\n" + failures + " CHECKS FAILED");
        return failures == 0 ? 0 : 1;
    }

    /** The lines of a file's (not static) imports of the split classes. */
    static List<int[]> splitImports(Analysis a, CompilationUnitTree cu, Set<String> splitClasses) {
        List<int[]> out = new ArrayList<>();
        String text = a.sources.get(a.file(cu));
        for (ImportTree it : cu.getImports()) {
            if (it.isStatic()) continue;
            Element e = a.trees.getElement(new TreePath(new TreePath(new TreePath(cu), it), it.getQualifiedIdentifier()));
            if (e instanceof TypeElement t && splitClasses.contains(t.getQualifiedName().toString())) {
                int is = a.start(cu, it);
                out.add(new int[]{is, text.indexOf('\n', is) + 1});
            }
        }
        return out;
    }

    static String tableDiff(Map<String, String> expected, Map<String, String> table) {
        List<String> d = new ArrayList<>();
        for (String k : expected.keySet()) if (!expected.get(k).equals(table.get(k))) d.add(k + ": " + table.get(k) + " instead of " + expected.get(k));
        for (String k : table.keySet()) if (!expected.containsKey(k)) d.add(k + ": not in the switch");
        return String.join("; ", d);
    }

    /**
     * Where the switch was, in the new method: [the statements from the lookup of the table to the end of its if,
     * the inside of the else (the default) or -1].
     */
    static int[] dispatchRange(Analysis a, CompilationUnitTree cu, MethodTree m, Spec spec) {
        int[][] found = {null};
        new TreePathScanner<Void, Void>() {
            @Override public Void visitBlock(BlockTree node, Void v) {
                List<? extends StatementTree> sts = node.getStatements();
                for (int i = 0; i + 1 < sts.size(); i++) {
                    if (sts.get(i) instanceof VariableTree var && var.getType().toString().equals(spec.action)
                            && var.getInitializer() != null && var.getInitializer().toString().startsWith("ACTIONS.get(")
                            && sts.get(i + 1) instanceof IfTree iff) {
                        int ds = -1, de = -1;
                        if (iff.getElseStatement() instanceof BlockTree eb) { ds = a.start(cu, eb) + 1; de = a.end(cu, eb) - 1; }
                        found[0] = new int[]{a.start(cu, var), a.end(cu, iff), ds, de};
                    }
                }
                return super.visitBlock(node, v);
            }
        }.scan(new TreePath(new TreePath(cu), m), null);
        return found[0];
    }
}
