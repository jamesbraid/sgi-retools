// One record per load or store whose address resolves to a constant outside the program's own memory (a
// device), from the instructions and their raw p-code, not from the decompiler. A plain helper class:
// scripts call ReAccessWalk.walk.
//   op          load, store, or rmw: a load, operations on its value, and a store of it to the same address
//               and width in one basic block, which is one record at the store, with loadSite
//   addressing  absolute     the address is built from constants in the function
//               base+offset  the base was loaded from a word of the image (base) and a displacement was added
//   value       on a store or rmw, what was stored: 0xHEX for a constant, load@0xSITE[,load@0xSITE] for a value that came
//               from loads in the same block, ? otherwise
//   uses        on a load or rmw, the operations in the same block that meet the loaded value with a constant, in
//               order and without repeats (at most MAX_USES), such as "and 0xff", "eq 0x3", "sub 0x7b2", "ltu 0x10"
//               (the loaded value is on the left: "ltu 0x10" is value < 0x10). Operations on a value derived from
//               the load count, so a chain "and 0xff" then "eq 0x3" lists both. A word read through a loaded pointer is
//               a new load, not a use of the pointer, and an addressing mode's own add is not an add. They are the walk's
//               own observations, as established as the address.
// A modify that crosses a branch is a load and a store. physical comes from RePhysical. site is the
// instruction's address, except that an access in a branch delay slot is at the branch: Ghidra gives the slot's
// p-code to it.
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

public final class ReAccessWalk {
    public static final class Access {
        public final Address site;
        public final Address function;
        public final long address;
        public final long physical;
        public final int width;
        public final String op;
        public final String addressing;
        public final Address base;      // null unless base+offset
        public final Address loadSite;  // null unless rmw
        public final String value;      // "" on a load
        public final List<String> uses; // empty on a plain store
        public String window = "";      // flow walk, addressing mapping: the named window address is an offset in
        public boolean block = true;    // the block walk finds the same record; false needs the flow walk
        public String bits = "";        // a stored value's known ones:zeros when it is not constant
        public int at = -1;             // a store's basic block, when the block graph is reported

        Access(Address site, Address function, long address, long physical, int width, String op,
               String addressing, Address base, Address loadSite, String value, List<String> uses) {
            this.site = site; this.function = function; this.address = address; this.physical = physical;
            this.width = width; this.op = op; this.addressing = addressing; this.base = base; this.loadSite = loadSite;
            this.value = value; this.uses = uses;
        }
    }

    public static final int MAX_USES = 8;
    /** An unknown index added to a smaller constant than this is a structure offset, not a table base. */
    static final long MIN_INDEXED = 0x10000;

    private ReAccessWalk() {}

    private static String value(ReBlockEval.Val v) {
        if (v.known) return "0x" + Long.toHexString(v.value);
        if (v.choices != null) {
            StringBuilder b = new StringBuilder();
            for (long c : v.choices) b.append(b.length() > 0 ? "|" : "").append("0x").append(Long.toHexString(c));
            return b.toString();
        }
        List<Long> sites = new ArrayList<>(v.loads);
        if (sites.isEmpty()) return "?";
        java.util.Collections.sort(sites);
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < sites.size() && i < 4; i++) b.append(i > 0 ? "," : "").append("load@0x").append(Long.toHexString(sites.get(i)));
        return b.toString();
    }

    public static List<Access> walk(Program program, Function f) {
        return walk(program, f, null, null);
    }

    /** The flow walk's records, with mapping and indexed addresses; unplaced[0] counts accesses it cannot address. */
    public static List<Access> walkFlow(Program program, Function f, ReBlockEval.Seeds seeds, int[] unplaced) {
        Set<String> block = new HashSet<>();
        for (Access x : walk(program, f)) block.add(x.site + " " + x.address + " " + x.width + " " + x.value);
        List<Access> out = walk(program, f, seeds, unplaced);
        // A delay slot that is also a branch target is walked twice, often to the same record.
        Set<String> seen = new HashSet<>();
        out.removeIf(x -> !seen.add(x.site + " " + x.address + " " + x.window + " " + x.width + " " + x.op + " " + x.addressing + " " + x.value));
        for (Access x : out)
            x.block = x.window.isEmpty() && block.contains(x.site + " " + x.address + " " + x.width + " " + x.value);
        return out;
    }

    private static final int DERIVE_ROUNDS = 4;

    /** Adds to seeds the window pointers that functions pass and return: an argument register every direct call
     *  site of a callee fills with the same window and offset (or any register, at a branch into it), and a v0
     *  every return of a function agrees on. */
    public static void derive(Program program, ReBlockEval.Seeds seeds, TaskMonitor monitor) throws Exception {
        if (seeds.arguments.isEmpty() && seeds.returns.isEmpty() && seeds.fields.isEmpty() && seeds.globals.isEmpty()
            && seeds.chains.isEmpty()) return;
        List<String[]> arguments = new ArrayList<>(seeds.arguments), returns = new ArrayList<>(seeds.returns);
        Map<Function, Map<String, List<String>>> passed = new HashMap<>();  // caller to "callee reg" to window+offset
        Map<String, String> returned = new HashMap<>();                     // function to window+offset
        List<Function> todo = new ArrayList<>();
        for (Function f : program.getFunctionManager().getFunctions(true))
            if (!f.isExternal() && !f.isThunk()) todo.add(f);
        Set<String> derived = new HashSet<>();
        ReBlockEval eval = new ReBlockEval(program);
        for (int round = 0; round < DERIVE_ROUNDS && !todo.isEmpty(); round++) {
            for (Function f : todo) {
                monitor.checkCancelled();
                Map<String, List<String>> calls = new HashMap<>();
                Set<String> back = new HashSet<>();
                eval.walkFlow(f, seeds, new ReBlockEval.Listener() {
                    @Override
                    public void call(Address site, Address direct, ReBlockEval.Val target) {
                        if (direct == null) return;
                        Function g = program.getFunctionManager().getFunctionAt(direct);
                        if (g == null) return;
                        for (int i = 0; i < 8; i++)
                            calls.computeIfAbsent(g.getName() + " a" + i, k -> new ArrayList<>()).add(pointer(eval.register("a" + i)));
                    }

                    @Override
                    public void jump(Function g) {
                        eval.pointers().forEach((r, v) ->
                            calls.computeIfAbsent(g.getName() + " " + r, k -> new ArrayList<>()).add(pointer(v)));
                    }

                    @Override
                    public void returned(ReBlockEval.Val v) {
                        back.add(pointer(v));
                    }
                });
                passed.put(f, calls);
                String one = back.size() == 1 ? back.iterator().next() : "";
                if (one.isEmpty()) returned.remove(f.getName());
                else returned.put(f.getName(), one);
            }
            Map<String, Set<String>> at = new HashMap<>();
            for (Map<String, List<String>> calls : passed.values())
                calls.forEach((k, v) -> at.computeIfAbsent(k, x -> new HashSet<>()).addAll(v));
            Set<String> next = new TreeSet<>();
            // A caller whose argument is not a window pointer says nothing about the others.
            at.forEach((k, v) -> {
                v.remove("");
                Set<String> windows = new HashSet<>();
                for (String s : v) windows.add(s.split(" ")[0]);
                if (v.size() == 1) next.add("a " + k + " " + v.iterator().next());
                // callers that pass different places in one window still pass that window
                else if (windows.size() == 1) next.add("a " + k + " " + ReBlockEval.UNPLACED + windows.iterator().next() + " 0");
            });
            returned.forEach((k, v) -> next.add("r " + k + " " + v));
            Set<String> changed = new HashSet<>();
            for (String s : next) if (!derived.contains(s)) changed.add(s.split(" ")[1]);
            for (String s : derived) if (!next.contains(s)) changed.add(s.split(" ")[1]);
            derived = next;
            seeds.arguments.clear();
            seeds.arguments.addAll(arguments);
            seeds.returns.clear();
            seeds.returns.addAll(returns);
            for (String s : next) {
                String[] c = s.split(" ");
                if (c[0].equals("a")) seeds.arguments.add(new String[] {Pattern.quote(c[1]), c[2], c[3], c[4]});
                else seeds.returns.add(new String[] {Pattern.quote(c[1]), c[2], c[3]});
            }
            // Walk again what the new seeds reach: the seeded callees, and the callers of a changed return.
            todo = new ArrayList<>();
            for (Function f : passed.keySet())
                if (changed.contains(f.getName()) || passed.get(f).keySet().stream().anyMatch(k -> changed.contains(k.split(" ")[0])))
                    todo.add(f);
            todo.sort(Comparator.comparing(Function::getEntryPoint));
        }
    }

    private static String pointer(ReBlockEval.Val v) {
        return v.window == null || ReBlockEval.internal(v.window) ? "" : v.window + " " + v.value;
    }

    private static List<Access> walk(Program program, Function f, ReBlockEval.Seeds seeds, int[] unplaced) {
        List<Access> out = new ArrayList<>();
        Map<Long, List<Access>> loads = new HashMap<>();   // a load site to the records it made
        Map<Long, List<Access>> byLoad = new HashMap<>();  // a load site to the records that now stand for it
        ReBlockEval eval = new ReBlockEval(program);
        AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
        boolean flow = seeds != null;
        ReBlockEval.Listener listener = new ReBlockEval.Listener() {
            // The device addresses an address value names, each with how it is known.
            private List<String[]> places(ReBlockEval.Val a) {
                List<String[]> places = new ArrayList<>();
                if (a.known) {
                    if (!eval.inImage(a.value, space))
                        places.add(new String[] {Long.toString(a.value), a.source >= 0 ? "base+offset" : "absolute", ""});
                } else if (a.choices != null) {
                    for (long c : a.choices)
                        if (!eval.inImage(c, space)) places.add(new String[] {Long.toString(c), "absolute", ""});
                } else if (flow && a.window != null && a.window.startsWith(ReBlockEval.UNPLACED)) {
                    places.add(new String[] {"0", "unplaced", a.window.substring(ReBlockEval.UNPLACED.length())});
                } else if (flow && a.window != null && !ReBlockEval.internal(a.window)) {
                    places.add(new String[] {Long.toString(a.value), "mapping", a.window});
                } else if (flow && a.partial && Long.compareUnsigned(a.value, MIN_INDEXED) >= 0 && !eval.inImage(a.value, space)) {
                    places.add(new String[] {Long.toString(a.value), "indexed", ""});
                }
                return places;
            }

            private Access marked(Access x, ReBlockEval.Val v, int block) {
                if (flow && !v.known && v.choices == null && (v.ones | v.zeros) != 0)
                    x.bits = "0x" + Long.toHexString(v.ones) + ":0x" + Long.toHexString(v.zeros);
                if (flow && seeds.blocks) x.at = block;
                return x;
            }

            private Access record(Address site, ReBlockEval.Val a, String[] place, int size, String op, Address loadSite,
                                  String value, List<String> uses) {
                long at = Long.parseLong(place[0]);
                Access x = new Access(site, f.getEntryPoint(), at,
                    RePhysical.toPhysical(program.getLanguage().getProcessor(), at), size, op, place[1],
                    place[1].equals("base+offset") ? space.getAddress(a.source) : null, loadSite, value, uses);
                x.window = place[2];
                return x;
            }

            // A loop may forget the offset it started from: its first iteration's place stands for the access.
            private List<String[]> placesAt(ReBlockEval.Val first, ReBlockEval.Val a) {
                ReBlockEval.Val early = flow ? first : null;
                // A constant plus a lost index is a worse answer than the window pointer the first pass had.
                boolean lost = !a.known && a.choices == null && (a.window == null || a.window.startsWith(ReBlockEval.STREAM)
                    || a.window.startsWith(ReBlockEval.UNPLACED));
                if (early == null || !(lost && early.window != null)) {
                    List<String[]> places = places(a);
                    if (!places.isEmpty() || early == null || !early.known) return places;
                }
                List<String[]> places = places(early);
                for (String[] place : places) if (!place[1].equals("mapping") && !place[1].equals("unplaced")) place[1] = "loop";
                return places;
            }

            private void count(ReBlockEval.Val a) {
                if (unplaced != null && !a.known && a.choices == null && (a.window == null
                    || ReBlockEval.internal(a.window) && !a.window.equals(ReBlockEval.STACK))
                    && !(a.partial && Long.compareUnsigned(a.value, MIN_INDEXED) >= 0)) unplaced[0]++;
            }

            @Override
            public void load(Address site, ReBlockEval.Val a, int size) {
                List<String[]> places = placesAt(eval.firstAddress(site.getOffset()), a);
                if (places.isEmpty()) count(a);
                for (String[] place : places) {
                    Access x = record(site, a, place, size, "load", null, "", new ArrayList<>());
                    out.add(x);
                    loads.computeIfAbsent(site.getOffset(), k -> new ArrayList<>()).add(x);
                    byLoad.computeIfAbsent(site.getOffset(), k -> new ArrayList<>()).add(x);
                }
            }

            private void ioctl(Address site, String role, long number) {
                out.add(new Access(site, f.getEntryPoint(), 0, 0, 0, "ioctl", role, null, null,
                    "0x" + Long.toHexString(number), new ArrayList<>()));
            }

            @Override
            public void written(Address site, long value) {
                if (!flow) return;
                for (long[] n : seeds.numbers)
                    if ((value & n[0]) == n[1]) ioctl(site, "constant", value & 0xffffffffL);
            }

            // A configured accessor routine reads or writes the register its argument names.
            @Override
            public void call(Address site, Address direct, ReBlockEval.Val target) {
                if (!flow || eval.callee() == null) return;
                if (seeds.senders.contains(eval.callee())) {
                    ReBlockEval.Val number = eval.register("a1");
                    if (number.known) ioctl(site, "sent", number.value & 0xffffffffL);
                }
                if (seeds.passes && direct != null)
                    for (int i = 0; i < 8; i++) {
                        ReBlockEval.Val v = eval.register("a" + i);
                        String to = pointer(v);
                        if (!to.isEmpty())
                            out.add(new Access(site, f.getEntryPoint(), i, 0, 0, "pass", eval.callee() + " " + to,
                                null, null, "", new ArrayList<>()));
                    }
                for (String[] rule : seeds.accessors) {
                    if (!eval.callee().matches(rule[0])) continue;
                    String op = rule[3].equals("r") ? "load" : "store";
                    ReBlockEval.Val at = eval.register("a" + rule[1]);
                    String stored = rule[2].equals("-") || op.equals("load") ? "" : value(eval.register("a" + rule[2]));
                    boolean narrow = program.getAddressFactory().getDefaultAddressSpace().getSize() == 32;
                    List<String[]> named = placesAt(eval.firstArgument(site.getOffset(), Integer.parseInt(rule[1])), at);
                    // an accessor reaches hardware even where the walk cannot say which
                    if (named.isEmpty() && !at.known && at.choices == null)
                        named.add(new String[] {"0", "unplaced", "unknown"});
                    for (String[] place : named) {
                        // a register holds a kernel address sign-extended; a load's address does not
                        if (narrow && !place[1].startsWith("mapping")) place[0] = Long.toString(Long.parseLong(place[0]) & 0xffffffffL);
                        Access x = record(site, at, place, Integer.parseInt(rule[4]), op, null, stored, new ArrayList<>());
                        if (seeds.blocks && op.equals("store")) x.at = eval.block();
                        out.add(x);
                    }
                }
            }

            @Override
            public void use(Address site, String op, long constant, java.util.Set<Long> from) {
                String u = op + " 0x" + Long.toHexString(constant);
                for (long l : from)
                    for (Access x : byLoad.getOrDefault(l, List.of()))
                        if (x.uses.size() < MAX_USES && !x.uses.contains(u)) x.uses.add(u);
            }

            @Override
            public void store(Address site, ReBlockEval.Val a, ReBlockEval.Val v, int size, int block) {
                if (a.window != null && a.window.startsWith(ReBlockEval.STREAM)) {
                    long key = Long.parseUnsignedLong(a.window.substring(ReBlockEval.STREAM.length()), 16);
                    out.add(new Access(site, f.getEntryPoint(), key, 0, size, "cursor",
                        a.value + " " + eval.streamEnd(a.window) + " " + eval.displacement(site), null, null, v.known ? value(v) : "", new ArrayList<>()));
                }
                if (flow && seeds.words && (v.known || v.choices != null) && !ReBlockEval.STACK.equals(a.window))
                    out.add(new Access(site, f.getEntryPoint(), 0, 0, size, "word", "", null, null, value(v), new ArrayList<>()));
                List<String[]> places = placesAt(eval.firstAddress(site.getOffset()), a);
                if (places.isEmpty()) count(a);
                for (String[] place : places) {
                    long at = Long.parseLong(place[0]);
                    // The nearest earlier load of the same address and width in this block whose value was changed.
                    Access pair = null;
                    if (v.modified) {
                        for (long l : v.loads)
                            for (Access ld : loads.getOrDefault(l, List.of()))
                                if (ld.address == at && ld.window.equals(place[2]) && ld.width == size
                                    && eval.blockOfLoad(l) == block
                                    && (pair == null || l > pair.site.getOffset())) pair = ld;
                    }
                    if (pair != null) {
                        out.remove(pair);
                        loads.get(pair.site.getOffset()).remove(pair);
                        Access m = record(site, a, place, size, "rmw", pair.site, value(v), pair.uses);
                        byLoad.get(pair.site.getOffset()).replaceAll(x -> x.address == at ? m : x);
                        out.add(marked(m, v, block));
                        continue;
                    }
                    out.add(marked(record(site, a, place, size, "store", null, value(v), new ArrayList<>()), v, block));
                }
            }
        };
        if (flow) eval.walkFlow(f, seeds, listener); else eval.walk(f, listener);
        if (flow) out.addAll(compares(program, f, seeds));
        if (flow && seeds.blocks && out.stream().anyMatch(x -> x.at >= 0)) {
            StringBuilder edges = new StringBuilder().append(eval.successors.size()).append(';');
            for (int a = 0; a < eval.successors.size(); a++)
                for (int b : eval.successors.get(a)) edges.append(a).append('>').append(b).append(',');
            out.add(new Access(f.getEntryPoint(), f.getEntryPoint(), 0, 0, 0, "cfg", "", null, null,
                edges.toString(), new ArrayList<>()));
        }
        // A store's block can be walked before the block that steps its pointer, so the step is read at the end.
        out.replaceAll(x -> {
            if (!x.op.equals("cursor")) return x;
            String[] at = x.addressing.split(" ");
            at[1] = Long.toString(eval.streamEnd(ReBlockEval.STREAM + Long.toHexString(x.address)));
            return new Access(x.site, x.function, x.address, 0, x.width, x.op, String.join(" ", at), null, null, x.value, x.uses);
        });
        return out;
    }

    // A dispatcher names its ioctls as `li r,N` (handled) and `slti r,s,N` (a range's end). The words are decoded
    // here, so that Ghidra's aliases for them do not matter.
    private static List<Access> compares(Program program, Function f, ReBlockEval.Seeds seeds) {
        List<Access> out = new ArrayList<>();
        for (String[] d : seeds.dispatchers) {
            if (!Pattern.compile(d[0]).matcher(f.getName()).find()) continue;
            long lo = Long.decode(d[1]), hi = Long.decode(d[2]);
            // A switch Ghidra cannot follow leaves its cases outside the body: read on to the next named function.
            Address end = null;
            for (Function g : program.getFunctionManager().getFunctions(f.getEntryPoint().next(), true))
                if (g.getSymbol().getSource() != SourceType.DEFAULT) {
                    end = g.getEntryPoint();
                    break;
                }
            for (Instruction in : program.getListing().getInstructions(f.getEntryPoint(), true)) {
                if (end == null ? !f.getBody().contains(in.getAddress()) : in.getAddress().compareTo(end) >= 0) break;
                int w;
                try {
                    w = program.getMemory().getInt(in.getAddress(), in.getProgram().getLanguage().isBigEndian());
                } catch (MemoryAccessException e) {
                    continue;
                }
                int op = w >>> 26, rs = (w >>> 21) & 31;
                String role = (op == 9 || op == 25 || op == 13) && rs == 0 ? "handled" : op == 10 || op == 11 ? "boundary" : null;
                long v = w & 0xffff;
                if (role != null && v >= lo && v <= hi)
                    out.add(new Access(in.getAddress(), f.getEntryPoint(), 0, 0, 0, "ioctl", role, null, null,
                        "0x" + Long.toHexString(v), new ArrayList<>()));
            }
        }
        return out;
    }

    /** Every function's accesses, sorted by site. */
    public static List<Access> walk(Program program, TaskMonitor monitor) throws Exception {
        List<Access> all = new ArrayList<>();
        for (Function f : program.getFunctionManager().getFunctions(true)) {
            monitor.checkCancelled();
            if (f.isExternal() || f.isThunk()) continue;
            all.addAll(walk(program, f));
        }
        all.sort(Comparator.comparing((Access a) -> a.site));
        return all;
    }
}
