// Block-local constant evaluation over a function's raw p-code, shared by ReCallWalk and ReAccessWalk. It
// follows constants through register copies, adds, shifts and ors, and through loads from read-only
// memory, until the block ends: a branch target, a branch or a call. It never runs the decompiler and
// uses no timeout, so what it finds does not depend on a budget or on how busy the host is.
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Symbol;
import java.math.BigInteger;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.FlowType;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

public final class ReBlockEval {
    /** A value: known, or a known constant plus something unknown ("partial"), with where it was read from. */
    public static final class Val {
        public final boolean known;
        public final boolean partial;
        public final long value;    // the value if known, the constant addend if partial
        public final long source;   // address of the image word it was read from, or of the table it was indexed in; -1 none
        public final boolean indexed;
        public final Set<Long> loads;  // sites of the loads this value depends on
        public boolean modified;       // some operation other than a copy or resize was applied to it
        public long[] choices;         // flow walk: the few constants paths disagree on; known is then false
        public String window;          // flow walk: value is an offset in this named window, not an address
        public long ones, zeros;       // the bits of an unknown value that a shift, mask or or still fixes

        Val(boolean known, boolean partial, long value, long source, boolean indexed, Set<Long> loads) {
            this.known = known; this.partial = partial; this.value = value; this.source = source;
            this.indexed = indexed; this.loads = loads;
        }
    }

    public interface Listener {
        /** A LOAD: its address, width and site. */
        default void load(Address site, Val address, int size) {}
        /** A STORE: the address, value, width and site, and the id of the basic block it is in. */
        default void store(Address site, Val address, Val value, int size, int block) {}
        /** CALL or CALLIND: target is null for a direct call, whose address is in direct. */
        default void call(Address site, Address direct, Val target) {}
        /** A BRANCH out of the function to the entry of another one. */
        default void tail(Address site, Address target) {}
        /** A block ends by branching into another function: the registers, pointers included, go with it. */
        default void jump(Function target) {}
        /** An operation that meets a loaded value with a constant: op is and, or, xor, shl, shr, sar, add, sub, mul, eq, ne,
         *  lt, le, gt, ge, ltu, leu, gtu or geu (value OP constant), loads the sites of the loads the value came from. */
        default void use(Address site, String op, long constant, Set<Long> loads) {}
        /** A constant a register or temporary was given or a read-only word held, for finding addresses of strings. */
        default void constant(Address site, long value) {}
        /** A register was left holding a constant. */
        default void written(Address site, long value) {}
        /** A RETURN, with the value register as it stands. */
        default void returned(Val value) {}
    }

    /** Where pointers into named windows come from, for the flow walk. */
    public static final class Seeds {
        /** function regex, register name, window, offset: the register holds a window pointer on entry. */
        public final List<String[]> arguments = new ArrayList<>();
        /** callee regex, window, offset: the call returns a window pointer. */
        public final List<String[]> returns = new ArrayList<>();
        /** functions regex or "", displacement, size, window, offset: such a load from an untraced pointer yields one. */
        public final List<String[]> fields = new ArrayList<>();
        /** symbol or section, displacement, size, window, offset: a load of that global yields one. */
        public final List<String[]> globals = new ArrayList<>();
        /** id, size, index and array displacement, then "disp:window:offset,...": a record table indexed to a pointer. */
        public final List<String[]> chains = new ArrayList<>();
        /** function regex, address register, value register or -, r or w, width: a call that accesses a register. */
        public final List<String[]> accessors = new ArrayList<>();
        /** Report the window pointers calls pass. */
        public boolean passes;
        /** Report every constant stored outside the stack, and each function's block graph. */
        public boolean words, blocks;
        /** Ioctl numbers: the calls that send one in a1, the constants that are one, and the dispatchers that compare. */
        public final Set<String> senders = new HashSet<>();
        public final List<long[]> numbers = new ArrayList<>();       // mask, value
        public final List<String[]> dispatchers = new ArrayList<>(); // functions regex, lo, hi
        /** Follow each untraced pointer a routine stores through, for command streams. */
        public boolean streams;
        /** Blocks flagged writable that hold the compiler's constants, such as a kernel's .sdata. */
        public final Set<String> literals = new HashSet<>();
        /** The one global pointer of a linked image, when its header states it. */
        public BigInteger gp;
    }

    public static final String STACK = "$sp";
    /** A window named with $ is the walk's own: the stack, a step of a record chain or a stored-through pointer. */
    public static final String STREAM = "$pk:";
    /** A pointer into the named window after an unknown index: the window holds, the offset does not. */
    public static final String UNPLACED = "$any:";
    private static final int LATEST_STATES = 8;

    public static boolean internal(String window) {
        return window != null && window.startsWith("$");
    }
    public static final int MAX_CHOICES = 4;
    private static final int MAX_ROUNDS_PER_BLOCK = 20;

    private static final Set<Long> NONE = Collections.emptySet();
    private static final Val UNKNOWN = new Val(false, false, 0, -1, false, NONE);

    private final Program program;
    private final Memory memory;
    private final boolean big;
    // What is known of each register or temporary written so far in the block. Entries never overlap.
    private static final class Slot {
        final String space;
        final long offset;
        final int size;
        final Val val;

        Slot(String space, long offset, int size, Val val) {
            this.space = space; this.offset = offset; this.size = size; this.val = val;
        }
    }

    private final Map<String, Slot> state = new HashMap<>();
    private Map<String, Slot> notTaken;   // after a branch-likely: what its fall-through sees
    private final Map<Long, Integer> loadBlock = new HashMap<>();
    private Set<Address> targets = new HashSet<>();
    private int block;
    private Seeds seeds;      // non-null during a flow walk
    private String callee;    // the name the last instruction called
    private Varnode[] kept;
    private Function current;
    private final Map<String, Long> streamEnd = new HashMap<>();
    private final Map<Long, Val> first = new HashMap<>();
    private final Map<Long, Val[]> firstCall = new HashMap<>();

    public ReBlockEval(Program program) {
        this.program = program;
        this.memory = program.getMemory();
        this.big = program.getLanguage().isBigEndian();
    }

    public int block() {
        return block;
    }

    /** The basic block a load site was seen in, for pairing a store with it. */
    public int blockOfLoad(long site) {
        Integer b = loadBlock.get(site);
        return b == null ? -1 : b;
    }

    public void walk(Function f, Listener l) {
        state.clear();
        loadBlock.clear();
        block = 0;
        targets = new HashSet<>();
        InstructionIterator scan = program.getListing().getInstructions(f.getBody(), true);
        while (scan.hasNext()) {
            Instruction in = scan.next();
            if (in.getFlowType().isCall()) continue;
            for (Address a : in.getFlows()) if (f.getBody().contains(a)) targets.add(a);
        }
        InstructionIterator it = program.getListing().getInstructions(f.getBody(), true);
        boolean first = true;
        while (it.hasNext()) {
            Instruction in = it.next();
            if (in.isInDelaySlot()) continue;
            if (!first && targets.contains(in.getAddress())) {
                state.clear();
                block++;
            }
            first = false;
            step(f, in, l);
            FlowType ft = in.getFlowType();
            if (ft.isCall() || ft.isTerminal() || (ft.isJump() && !ft.isConditional())) {
                state.clear();
                block++;
            } else if (ft.isJump()) {
                block++;
            }
        }
    }

    public List<List<Integer>> successors = new ArrayList<>();   // of the last walkFlow's blocks

    /** Like walk, but values flow across the function's blocks: a join keeps what every path agrees on, or the
     *  few constants they give, and calls keep the registers the calling convention preserves. */
    public void walkFlow(Function f, Seeds seeds, Listener l) {
        this.seeds = seeds;
        loadBlock.clear();
        targets = new HashSet<>();
        List<Instruction> code = new ArrayList<>();
        InstructionIterator it = program.getListing().getInstructions(f.getBody(), true);
        while (it.hasNext()) {
            Instruction in = it.next();
            if (!in.isInDelaySlot()) code.add(in);
        }
        if (code.isEmpty()) return;
        Map<Address, Integer> index = new HashMap<>();
        for (int i = 0; i < code.size(); i++) index.put(code.get(i).getAddress(), i);
        // A branch may land on another branch's delay slot: that instruction runs alone, then what follows it.
        int plain = code.size();
        for (int i = 0; i < plain; i++)
            for (Address a : code.get(i).getFlows()) {
                Instruction slot = program.getListing().getInstructionAt(a);
                if (code.get(i).getFlowType().isCall() || index.containsKey(a) || slot == null
                    || !slot.isInDelaySlot() || !f.getBody().contains(a)) continue;
                index.put(a, code.size());
                code.add(slot);
            }
        TreeSet<Integer> leaders = new TreeSet<>();
        leaders.add(0);
        for (int i = 0; i < code.size(); i++) {
            FlowType ft = code.get(i).getFlowType();
            if (ft.isCall() || (!ft.isJump() && !ft.isTerminal())) continue;
            if (i + 1 < code.size()) leaders.add(i + 1);
            for (Address a : code.get(i).getFlows()) if (index.containsKey(a)) leaders.add(index.get(a));
        }
        for (int i = plain; i < code.size(); i++) {
            Integer next = index.get(code.get(i).getMaxAddress().next());
            leaders.add(i);
            if (next != null) leaders.add(next);
        }
        List<Integer> starts = new ArrayList<>(leaders);
        int n = starts.size();
        Map<Integer, Integer> blockAt = new HashMap<>();
        for (int k = 0; k < n; k++) blockAt.put(starts.get(k), k);
        List<List<Integer>> succ = new ArrayList<>();
        for (int k = 0; k < n; k++) {
            int end = k + 1 < n ? starts.get(k + 1) : code.size();
            Instruction last = code.get(end - 1);
            FlowType ft = last.getFlowType();
            List<Integer> out = new ArrayList<>();
            if (starts.get(k) >= plain) {
                Integer next = index.get(last.getMaxAddress().next());
                if (next != null) out.add(blockAt.get(next));
                succ.add(out);
                continue;
            }
            if (!ft.isCall())
                for (Address a : last.getFlows()) if (index.containsKey(a)) out.add(blockAt.get(index.get(a)));
            if (ft.hasFallthrough() && !alwaysTaken(last) && end < plain) out.add(k + 1);
            succ.add(out);
        }
        successors = succ;
        List<Map<String, Slot>> in = new ArrayList<>(Collections.nCopies(n, (Map<String, Slot>) null));
        List<Map<String, Slot>> early = new ArrayList<>(in);
        in.set(0, entry(f));
        early.set(0, in.get(0));
        // A block's state is the meet of what each block now leads in with, not of all it ever led in with.
        List<Map<Integer, Map<String, Slot>>> edges = new ArrayList<>();
        for (int k = 0; k < n; k++) edges.add(new TreeMap<>());
        edges.get(0).put(-1, in.get(0));
        int[] changes = new int[n];
        TreeSet<Integer> work = new TreeSet<>();
        work.add(0);
        Listener quiet = new Listener() {};
        boolean[] entered = new boolean[n];     // reached from the entry, which what follows leaves alone
        for (boolean fromEntry = true; !work.isEmpty(); fromEntry = false) {
            for (int rounds = 0; !work.isEmpty() && rounds < MAX_ROUNDS_PER_BLOCK * n; rounds++) {
                int k = work.pollFirst();
                run(f, code, starts, k, in.get(k), quiet);
                for (int s : succ.get(k)) {
                    if (entered[s]) continue;
                    Map<String, Slot> old = in.get(s);
                    Map<String, Slot> from = notTaken != null && s == k + 1 ? notTaken : state;
                    edges.get(s).put(k, new HashMap<>(from));
                    Map<String, Slot> merged = null;
                    for (Map<String, Slot> e : edges.get(s).values()) merged = merged == null ? new HashMap<>(e) : meet(merged, e);
                    // A block still changing only loses values from here on, so the walk ends.
                    if (old != null && ++changes[s] > LATEST_STATES) merged = meet(old, merged);
                    if (old == null) early.set(s, merged);
                    if (old == null || !same(old, merged)) {
                        in.set(s, merged);
                        work.add(s);
                    }
                }
            }
            if (fromEntry) for (int k = 0; k < n; k++) entered[k] = in.get(k) != null;
            // A block no path enters, such as a case behind an unresolved jump, starts from nothing and feeds
            // what follows it. A cycle with no way in starts at its first block.
            work = unentered(code, starts, succ, in, plain);
            for (int k : work) {
                state.clear();
                seedGp(f);
                in.set(k, new HashMap<>(state));
                early.set(k, in.get(k));
                edges.get(k).put(-1, in.get(k));
            }
        }
        // A loop's first iteration has offsets the converged state forgets.
        first.clear();
        firstCall.clear();
        for (block = 0; block < n; block++)
            if (early.get(block) != null && !same(early.get(block), in.get(block)))
                run(f, code, starts, block, early.get(block), new Listener() {
                    @Override
                    public void load(Address site, Val address, int size) {
                        first.put(site.getOffset(), address);
                    }

                    @Override
                    public void store(Address site, Val address, Val value, int size, int b) {
                        first.put(site.getOffset(), address);
                    }

                    @Override
                    public void call(Address site, Address direct, Val target) {
                        Val[] arguments = new Val[8];
                        for (int i = 0; i < 8; i++) arguments[i] = register("a" + i);
                        firstCall.put(site.getOffset(), arguments);
                    }
                });
        // A block no path reaches (an unresolved switch case) starts from nothing.
        for (block = 0; block < n; block++)
            if (starts.get(block) < plain || in.get(block) != null) {
                run(f, code, starts, block, in.get(block), l);
                Instruction last = code.get((block + 1 < n ? starts.get(block + 1) : code.size()) - 1);
                if (!last.getFlowType().isJump()) continue;
                for (Address a : last.getFlows()) {
                    Function g = program.getFunctionManager().getFunctionAt(a);
                    if (g != null && !g.equals(f) && !f.getBody().contains(a)) l.jump(g);
                }
            }
        this.seeds = null;
    }

    // MIPS `bgezl zero` is how a compiler writes a likely unconditional branch; Ghidra gives it a fall-through.
    private static boolean alwaysTaken(Instruction in) {
        String m = in.getMnemonicString().replace("_", "");
        return (m.equals("bgez") || m.equals("bgezl")) && Arrays.toString(in.getOpObjects(0)).equals("[zero]");
    }

    // The blocks still without a state that no other such block leads to; in a cycle, the first one. A lone
    // instruction that is no jump is padding, and would only take values away from the block after it.
    private static TreeSet<Integer> unentered(List<Instruction> code, List<Integer> starts, List<List<Integer>> succ,
            List<Map<String, Slot>> in, int plain) {
        TreeSet<Integer> open = new TreeSet<>(), led = new TreeSet<>();
        for (int k = 0; k < starts.size(); k++) {
            int end = k + 1 < starts.size() ? starts.get(k + 1) : code.size();
            if (in.get(k) == null && starts.get(k) < plain
                && (end - starts.get(k) > 1 || code.get(starts.get(k)).getFlowType().isJump())) open.add(k);
        }
        for (int k : open) for (int s : succ.get(k)) if (s != k) led.add(s);
        TreeSet<Integer> roots = new TreeSet<>(open);
        roots.removeAll(led);
        if (roots.isEmpty() && !open.isEmpty()) roots.add(open.first());
        return roots;
    }

    private void run(Function f, List<Instruction> code, List<Integer> starts, int k, Map<String, Slot> from, Listener l) {
        state.clear();
        notTaken = null;
        if (from != null) state.putAll(from);
        int end = k + 1 < starts.size() ? starts.get(k + 1) : code.size();
        for (int i = starts.get(k); i < end; i++) {
            Instruction in = code.get(i);
            callee = null;
            current = f;
            step(f, in, l);
            if (in.getFlowType().isCall()) afterCall();
        }
    }

    private Map<String, Slot> entry(Function f) {
        state.clear();
        seed("sp", STACK, 0);
        seedGp(f);
        seedT9(f);
        for (String[] a : seeds.arguments)
            if (f.getName().matches(a[0])) seed(a[1], a[2], Long.decode(a[3]));
        return new HashMap<>(state);
    }

    // gp is fixed: Ghidra's context is set for some functions of a linked image only, so the header's value wins.
    private void seedGp(Function f) {
        Register gp = program.getRegister("gp");
        if (gp == null) return;
        BigInteger value = prologueGp(f);
        if (value == null) value = seeds.gp;
        RegisterValue set = program.getProgramContext().getRegisterValue(gp, f.getEntryPoint());
        if (value == null && set != null && set.hasValue()) value = set.getUnsignedValue();
        if (value != null)
            write(new Varnode(gp.getAddress(), gp.getMinimumByteSize()),
                new Val(true, false, mask(value.longValue(), gp.getMinimumByteSize()), -1, false, NONE), false);
    }

    // A local entry point skips the prologue that computes gp from t9, so it has the prologue's value.
    private BigInteger prologueGp(Function f) {
        Address start = f.getEntryPoint().getOffset() < 12 ? null : f.getEntryPoint().subtract(12);
        if (start == null) return null;
        Instruction lui = program.getListing().getInstructionAt(start);
        Instruction add = lui == null ? null : lui.getNext();
        Instruction sum = add == null ? null : add.getNext();
        if (sum == null || !sets(lui, "lui") || !sets(add, "addiu") && !sets(add, "daddiu")
            || !sets(sum, "addu") && !sets(sum, "daddu")) return null;
        Register from = sum.getRegister(2);
        if (from == null || !half(from, "t9") || lui.getScalar(1) == null || add.getScalar(2) == null) return null;
        long gp = start.getOffset() + ((long) (int) (lui.getScalar(1).getUnsignedValue() << 16)) + add.getScalar(2).getSignedValue();
        return BigInteger.valueOf((int) gp);
    }

    // the 32-bit forms of an instruction name the low half of a 64-bit register, such as gp_lo
    private static boolean half(Register r, String name) {
        return r.getName().equals(name) || r.getName().equals(name + "_lo");
    }

    private static boolean sets(Instruction in, String mnemonic) {
        Register r = in.getRegister(0);
        return in.getMnemonicString().equals(mnemonic) && r != null && half(r, "gp");
    }

    // PIC code computes its gp from t9, which a MIPS caller leaves holding the callee's address.
    private void seedT9(Function f) {
        Register t9 = program.getRegister("t9");
        if (t9 == null) return;
        write(new Varnode(t9.getAddress(), t9.getMinimumByteSize()),
            new Val(true, false, mask(f.getEntryPoint().getOffset(), t9.getMinimumByteSize()), -1, false, NONE), false);
    }

    private void seed(String register, String window, long offset) {
        Register r = program.getRegister(register);
        if (r == null) return;
        Varnode v = new Varnode(r.getAddress(), r.getMinimumByteSize());
        Val val = new Val(false, false, offset, -1, false, NONE);
        val.window = window;
        write(v, val, false);
    }

    /** The registers holding a window pointer at this point of the walk, by name. */
    public Map<String, Val> pointers() {
        Map<String, Val> out = new TreeMap<>();
        for (Slot s : state.values()) {
            if (s.val.window == null || internal(s.val.window)) continue;
            Register r = s.space.equals("register") ? program.getRegister(
                program.getAddressFactory().getAddressSpace("register").getAddress(s.offset), s.size) : null;
            if (r != null) out.put(r.getName(), s.val);
        }
        return out;
    }

    /** What is known of a register at this point of the walk. */
    public Val register(String name) {
        Register r = program.getRegister(name);
        return r == null ? UNKNOWN : read(new Varnode(r.getAddress(), r.getMinimumByteSize()));
    }

    /** The address a site had on the first pass into its block, when a later pass lost it; else null. */
    public Val firstAddress(long site) {
        return first.get(site);
    }

    // A spilled register or a returned pointer kept in the frame: the flow walk follows it by its sp offset.
    private Varnode stackSlot(Val address, int size) {
        if (seeds == null || !STACK.equals(address.window)) return null;
        AddressSpace stack = program.getAddressFactory().getStackSpace();
        return new Varnode(stack.getAddress(address.value), size);
    }

    private void afterCall() {
        state.values().removeIf(s -> !preserved(s));
        seedGp(current);
        if (callee == null) return;
        for (String[] r : seeds.returns)
            if (callee.matches(r[0])) seed("v0", r[1], Long.decode(r[2]));
    }

    private boolean preserved(Slot s) {
        if (s.space.equals("stack")) return true;
        if (!s.space.equals("register")) return false;
        if (kept == null) kept = program.getCompilerSpec().getDefaultCallingConvention().getUnaffectedList();
        for (Varnode v : kept)
            if (v.getAddress().getAddressSpace().getName().equals(s.space) && v.getOffset() <= s.offset
                && s.offset + s.size <= v.getOffset() + v.getSize()) return true;
        return false;
    }

    private static boolean equal(Val a, Val b) {
        return a.known == b.known && a.partial == b.partial && a.value == b.value && a.source == b.source
            && a.indexed == b.indexed && java.util.Objects.equals(a.window, b.window) && Arrays.equals(a.choices, b.choices)
            && a.ones == b.ones && a.zeros == b.zeros;
    }

    private static boolean same(Map<String, Slot> a, Map<String, Slot> b) {
        if (!a.keySet().equals(b.keySet())) return false;
        for (Map.Entry<String, Slot> e : a.entrySet())
            if (!equal(e.getValue().val, b.get(e.getKey()).val)) return false;
        return true;
    }

    private static long[] constants(Val v) {
        if (v.known) return new long[] {v.value};
        return v.choices;
    }

    private static Val choose(TreeSet<Long> set, Set<Long> loads) {
        if (set.size() == 1) return new Val(true, false, set.first(), -1, false, loads);
        Val r = new Val(false, false, 0, -1, false, loads);
        if (set.size() <= MAX_CHOICES) r.choices = set.stream().mapToLong(Long::longValue).toArray();
        return r;
    }

    private static String into(Val v) {
        if (v.window == null) return null;
        if (v.window.startsWith(UNPLACED)) return v.window.substring(UNPLACED.length());
        return internal(v.window) ? null : v.window;
    }

    private static Map<String, Slot> meet(Map<String, Slot> a, Map<String, Slot> b) {
        Map<String, Slot> out = new HashMap<>();
        for (Map.Entry<String, Slot> e : a.entrySet()) {
            Slot x = e.getValue(), y = b.get(e.getKey());
            if (y == null) continue;
            if (equal(x.val, y.val)) {
                out.put(e.getKey(), x);
            } else if (constants(x.val) != null && constants(y.val) != null) {
                TreeSet<Long> set = new TreeSet<>();
                for (long v : constants(x.val)) set.add(v);
                for (long v : constants(y.val)) set.add(v);
                Val r = choose(set, union(x.val.loads, y.val.loads));
                r.modified = x.val.modified || y.val.modified;
                if (r.known || r.choices != null) out.put(e.getKey(), new Slot(x.space, x.offset, x.size, r));
            } else if (into(x.val) != null && into(x.val).equals(into(y.val))) {
                // paths that agree on the window but not the offset keep the window
                out.put(e.getKey(), new Slot(x.space, x.offset, x.size, window(UNPLACED + into(x.val), 0)));
            }
        }
        return out;
    }

    private static long mask(long v, int size) {
        return size >= 8 ? v : v & ((1L << (8 * size)) - 1);
    }

    private static long sext(long v, int size) {
        return size >= 8 ? v : (v << (64 - 8 * size)) >> (64 - 8 * size);
    }

    private String key(Varnode v) {
        return v.getAddress().getAddressSpace().getName() + ":" + v.getOffset() + ":" + v.getSize();
    }

    // The instruction whose memory operand p-code of `in` reaches: a branch carries its delay slot's.
    private Instruction memoryAt(Instruction in) {
        return in.getDelaySlotDepth() > 0 ? program.getListing().getInstructionAfter(in.getAddress()) : in;
    }

    private static final class Operand {
        Register base;
        long disp;
    }

    private static Operand operand(Instruction in) {
        if (in == null || in.getNumOperands() < 2) return null;
        Operand o = new Operand();
        for (Object x : in.getOpObjects(1)) {
            if (x instanceof Register) o.base = (Register) x;
            else if (x instanceof Scalar) o.disp = ((Scalar) x).getSignedValue();
        }
        return o.base == null ? null : o;
    }

    private static boolean untraced(Val v) {
        return !v.known && !v.partial && v.choices == null && v.window == null;
    }

    private static Val window(String window, long offset) {
        Val v = new Val(false, false, offset, -1, false, NONE);
        v.window = window;
        return v;
    }

    private Address symbol(String name) {
        MemoryBlock section = name.startsWith(".") ? memory.getBlock(name) : null;
        if (section != null) return section.getStart();
        for (Symbol x : program.getSymbolTable().getSymbols(name)) return x.getAddress();
        return null;
    }

    /** The window pointer a configured load yields: a record chain's next step, a global or a record's field. */
    private Val pointerFrom(Function f, Instruction in, Val address, int size) {
        Operand o = operand(memoryAt(in));
        if (o == null) return null;
        String base = o.base.getName();
        boolean frame = base.equals("sp") || base.equals("zero");
        Val held = register(base);
        for (String[] c : seeds.chains) {
            if (!Arrays.asList(c[1].split("\\|")).contains(Integer.toString(size))) continue;
            String id = c[0], at = held.window;
            if (!frame && o.disp == Long.parseLong(c[2])) return window("$ci:" + id, 0);
            if (o.disp == Long.parseLong(c[3]) && !frame && !held.known && (at == null || at.startsWith(STREAM)))
                return window("$cp:" + id, 0);
            if (("$cq:" + id).equals(at) && o.disp == 0) return window("$cr:" + id, 0);
            if (("$cr:" + id).equals(at))
                for (String field : c[4].split(",")) {
                    String[] part = field.split(":");
                    if (o.disp == Long.parseLong(part[0])) return window(part[1], Long.parseLong(part[2]));
                }
        }
        if (address.known)
            for (String[] g : seeds.globals) {
                Address at = symbol(g[0]);
                if (at != null && (g[2].isEmpty() || Arrays.asList(g[2].split("\\|")).contains(Integer.toString(size)))
                    && address.value == at.getOffset() + Long.parseLong(g[1])) return window(g[3], Long.parseLong(g[4]));
            }
        if (frame || base.equals("gp") || held.known || held.choices != null
            || held.window != null && !held.window.startsWith(STREAM)) return null;
        for (String[] field : seeds.fields)
            if (o.disp == Long.parseLong(field[1]) && size == Integer.parseInt(field[2]) && f.getName().matches(field[0]))
                return window(field[3], Long.parseLong(field[4]));
        return null;
    }

    // A pointer nothing names still has an identity while only constants move it: give it one where it is first stored through.
    private void openStream(Instruction in) {
        Instruction at = memoryAt(in);
        if (at == null || Arrays.stream(at.getPcode()).noneMatch(x -> x.getOpcode() == PcodeOp.STORE)) return;
        Operand o = operand(at);
        if (o == null || o.base.getName().equals("sp") || o.base.getName().equals("gp")) return;
        Val p = register(o.base.getName());
        // An unknown buffer plus a small constant is still a fresh pointer; only a large constant is a table base.
        if (!untraced(p) && !(p.partial && p.window == null && Long.compareUnsigned(p.value, ReAccessWalk.MIN_INDEXED) < 0)) return;
        seed(o.base.getName(), STREAM + Long.toHexString(at.getAddress().getOffset()), 0);
    }

    /** The argument a call had on the first pass into its block; else null. */
    public Val firstArgument(long site, int index) {
        Val[] arguments = firstCall.get(site);
        return arguments == null ? null : arguments[index];
    }

    /** How far the walk saw a stream's pointer stepped. */
    public long streamEnd(String stream) {
        return streamEnd.getOrDefault(stream, Long.MIN_VALUE);
    }

    /** The offset the memory instruction at site adds to its base register. */
    public long displacement(Address site) {
        Operand o = operand(memoryAt(program.getListing().getInstructionAt(site)));
        return o == null ? 0 : o.disp;
    }

    /** The name the current instruction calls, or null. */
    public String callee() {
        return callee;
    }

    private Val read(Varnode v) {
        if (v.isConstant()) return new Val(true, false, mask(v.getOffset(), v.getSize()), -1, false, NONE);
        if (v.isRegister()) {
            Register r = program.getRegister(v.getAddress(), v.getSize());
            if (r != null && (r.getName().equals("zero") || r.getName().equals("r0")))
                return new Val(true, false, 0, -1, false, NONE);
        }
        Slot exact = state.get(key(v));
        if (exact != null) return exact.val;
        String space = v.getAddress().getAddressSpace().getName();
        long o = v.getOffset();
        for (Slot s : state.values()) {
            if (!s.space.equals(space) || s.offset > o || s.offset + s.size < o + v.getSize()) continue;
            // A part of a wider value: take its bytes, counting from the most significant end when big-endian.
            Val part;
            long shift = big ? 8L * (s.offset + s.size - (o + v.getSize())) : 8L * (o - s.offset);
            if (s.val.window != null && shift == 0) {
                part = new Val(false, false, s.val.value, -1, false, s.val.loads);
                part.window = s.val.window;
            } else if (s.val.choices != null) {
                TreeSet<Long> set = new TreeSet<>();
                for (long c : s.val.choices) set.add(mask(shift >= 64 ? 0 : c >>> shift, v.getSize()));
                part = choose(set, s.val.loads);
            } else if (!s.val.known && !s.val.partial) {
                part = new Val(false, false, 0, -1, false, s.val.loads);
            } else {
                part = new Val(s.val.known, s.val.partial, mask(shift >= 64 ? 0 : s.val.value >>> shift, v.getSize()),
                    s.val.source, s.val.indexed, s.val.loads);
            }
            part.modified = s.val.modified;
            if (!part.known) {
                long down = shift >= 64 ? 0 : shift;
                part.ones = mask(s.val.ones >>> down, v.getSize());
                part.zeros = mask(s.val.zeros >>> down, v.getSize());
            }
            return part;
        }
        return UNKNOWN;
    }

    private void write(Varnode out, Val v, boolean guarded) {
        if (out == null) return;
        String space = out.getAddress().getAddressSpace().getName();
        long o = out.getOffset();
        state.values().removeIf(s -> s.space.equals(space) && s.offset < o + out.getSize() && o < s.offset + s.size);
        // a p-code temporary lives and dies inside the guarded path, so its value holds
        Val kept = guarded && !out.isUnique() ? new Val(false, false, 0, -1, false, v.loads) : v;
        state.put(key(out), new Slot(space, o, out.getSize(), kept));
    }

    private static Set<Long> union(Set<Long> a, Set<Long> b) {
        if (a.isEmpty()) return b;
        if (b.isEmpty()) return a;
        Set<Long> u = new HashSet<>(a);
        u.addAll(b);
        return u;
    }

    // Offsets in a named window move with the pointer; a set of constants folds member by member.
    private Val flowFold(PcodeOp op, int size, Val a, Val b) {
        int c = op.getOpcode();
        boolean copy = c == PcodeOp.COPY || c == PcodeOp.INT_ZEXT || c == PcodeOp.INT_SEXT || c == PcodeOp.SUBPIECE;
        if (c == PcodeOp.INT_LEFT && a.window != null && a.window.startsWith("$ci:")) return a;   // scaled to words
        if (a.window != null && b.window != null && c == PcodeOp.INT_ADD) {
            Val p = a.window.startsWith("$cp:") ? a : b, i = p == a ? b : a;
            if (p.window.startsWith("$cp:") && i.window.equals("$ci:" + p.window.substring(4)))
                return window("$cq:" + p.window.substring(4), 0);
        }
        if (a.window != null || b.window != null) {
            Val w = a.window != null ? a : b, k = w == a ? b : a;
            boolean moves = c == PcodeOp.INT_ADD || c == PcodeOp.INT_OR || (c == PcodeOp.INT_SUB && w == a);
            if (moves && w.window.startsWith(UNPLACED)) return window(w.window, 0);
            long offset;
            if (copy && a.window != null) offset = w.value;
            else if ((c == PcodeOp.INT_ADD || c == PcodeOp.INT_OR) && k.known) offset = w.value + signed(k.value, size);
            else if (c == PcodeOp.INT_SUB && k.known && w == a) offset = w.value - signed(k.value, size);
            else if (moves && !k.known && k.window == null && !internal(w.window)) return window(UNPLACED + w.window, 0);
            else return null;
            Val r = new Val(false, false, offset, -1, false, union(a.loads, b.loads));
            r.window = w.window;
            return r;
        }
        if (a.choices == null && b.choices == null) return null;
        long[] left = constants(a), right = op.getNumInputs() > 1 ? constants(b) : new long[] {0};
        if (left == null || right == null) return null;
        TreeSet<Long> set = new TreeSet<>();
        for (long x : left)
            for (long y : right) {
                Val r = foldOp(op, size, new Val(true, false, x, -1, false, NONE), new Val(true, false, y, -1, false, NONE));
                if (!r.known) return null;
                set.add(r.value);
            }
        return choose(set, union(a.loads, b.loads));
    }

    private static long signed(long v, int size) {
        return sext(v, size);
    }

    private Val fold(PcodeOp op, int size, Val a, Val b) {
        Val r = seeds == null ? null : flowFold(op, size, a, b);
        if (r == null) r = foldOp(op, size, a, b);
        int c = op.getOpcode();
        r.modified = (c == PcodeOp.COPY || c == PcodeOp.INT_ZEXT || c == PcodeOp.INT_SEXT || c == PcodeOp.SUBPIECE)
            ? a.modified : true;
        if (!r.known && r.choices == null && r.window == null) knownBits(op, size, a, b, r);
        return r;
    }

    private static void knownBits(PcodeOp op, int size, Val a, Val b, Val r) {
        int from = op.getInput(0).getSize();
        long in = mask(-1L, from);
        long o1 = (a.known ? a.value : a.ones) & in, z1 = (a.known ? ~a.value : a.zeros) & in, ones = 0, zeros = 0;
        long o2 = b.known ? b.value : b.ones, z2 = b.known ? ~b.value : b.zeros;
        switch (op.getOpcode()) {
            case PcodeOp.COPY: case PcodeOp.INT_SEXT: ones = o1; zeros = z1; break;
            case PcodeOp.INT_ZEXT: ones = o1; zeros = z1 | ~in; break;
            case PcodeOp.SUBPIECE: if (op.getInput(1).getOffset() == 0) { ones = o1; zeros = z1; } break;
            case PcodeOp.INT_AND: ones = o1 & o2; zeros = z1 | z2; break;
            case PcodeOp.INT_OR: ones = o1 | o2; zeros = z1 & z2; break;
            case PcodeOp.INT_LEFT:
                if (b.known && b.value >= 0 && b.value < 64) { ones = o1 << b.value; zeros = (z1 << b.value) | ((1L << b.value) - 1); }
                break;
            case PcodeOp.INT_RIGHT:
                if (b.known && b.value >= 0 && b.value < 64) { ones = o1 >>> b.value; zeros = (z1 >>> b.value) | ~(in >>> b.value); }
                break;
            default:
        }
        r.ones = mask(ones, size);
        r.zeros = mask(zeros, size);
    }

    private Val foldOp(PcodeOp op, int size, Val a, Val b) {
        Set<Long> loads = union(a.loads, b.loads);
        long src = a.source >= 0 ? a.source : b.source;
        boolean idx = a.indexed || b.indexed;
        switch (op.getOpcode()) {
            case PcodeOp.COPY: return new Val(a.known, a.partial, mask(a.value, size), a.source, a.indexed, a.loads);
            case PcodeOp.INT_ZEXT:
                return new Val(a.known, a.partial, a.value, a.source, a.indexed, a.loads);
            case PcodeOp.INT_SEXT:
                return new Val(a.known, a.partial, a.known || a.partial ? mask(sext(a.value, op.getInput(0).getSize()), size) : 0,
                    a.source, a.indexed, a.loads);
            case PcodeOp.SUBPIECE: {
                if (!a.known) return new Val(false, false, 0, -1, false, a.loads);
                long shift = 8 * op.getInput(1).getOffset();
                return new Val(true, false, mask(shift >= 64 ? 0 : a.value >>> shift, size), a.source, false, a.loads);
            }
            case PcodeOp.INT_ADD: case PcodeOp.INT_SUB: {
                boolean add = op.getOpcode() == PcodeOp.INT_ADD;
                if (a.known && b.known) return new Val(true, false, mask(add ? a.value + b.value : a.value - b.value, size), src, false, loads);
                if (add && a.known && !b.known && !b.partial) return new Val(false, true, a.value, src, true, loads);
                if (add && b.known && !a.known && !a.partial) return new Val(false, true, b.value, src, true, loads);
                if (add && a.known && b.partial) return new Val(false, true, mask(a.value + b.value, size), b.source, true, loads);
                if (add && b.known && a.partial) return new Val(false, true, mask(a.value + b.value, size), a.source, true, loads);
                return new Val(false, false, 0, -1, false, loads);
            }
            case PcodeOp.INT_2COMP:
                return a.known ? new Val(true, false, mask(-a.value, size), a.source, false, a.loads)
                    : new Val(false, false, 0, -1, false, a.loads);
            case PcodeOp.INT_OR: case PcodeOp.INT_AND: case PcodeOp.INT_XOR: case PcodeOp.INT_LEFT: case PcodeOp.INT_RIGHT:
            case PcodeOp.INT_SRIGHT: case PcodeOp.INT_MULT: {
                if (!(a.known && b.known)) {
                    // A mask or shift of a table load keeps what it was loaded from.
                    Val u = a.known ? b : a;
                    boolean keep = (a.known || b.known) && u.indexed;
                    return new Val(false, false, 0, keep ? u.source : -1, keep, loads);
                }
                long r;
                switch (op.getOpcode()) {
                    case PcodeOp.INT_OR: r = a.value | b.value; break;
                    case PcodeOp.INT_AND: r = a.value & b.value; break;
                    case PcodeOp.INT_XOR: r = a.value ^ b.value; break;
                    case PcodeOp.INT_LEFT: r = b.value >= 64 ? 0 : a.value << b.value; break;
                    case PcodeOp.INT_RIGHT: r = b.value >= 64 ? 0 : a.value >>> b.value; break;
                    case PcodeOp.INT_SRIGHT: r = sext(a.value, op.getInput(0).getSize()) >> Math.min(63, b.value); break;
                    default: r = a.value * b.value;
                }
                return new Val(true, false, mask(r, size), src, false, loads);
            }
            default:
                return new Val(false, false, 0, -1, false, loads);
        }
    }

    private String name(Address a) {
        Function g = program.getFunctionManager().getFunctionAt(a);
        return g == null ? null : g.getName();
    }

    private boolean readOnly(Address a) {
        MemoryBlock b = memory.getBlock(a);
        // .lit4/.lit8 are the compiler's literal pools: flagged writable, never written.
        return b != null && b.isInitialized() && (!b.isWrite() || b.getName().startsWith(".lit")
            || seeds != null && seeds.literals.contains(b.getName()));
    }

    private long word(Address a, int size) throws Exception {
        byte[] buf = new byte[size];
        memory.getBytes(a, buf);
        long v = 0;
        for (int i = 0; i < size; i++) {
            int bt = buf[big ? i : size - 1 - i] & 0xff;
            v = (v << 8) | bt;
        }
        return v;
    }

    private Address addr(AddressSpace space, long v) {
        try {
            return space.getAddress(v);
        } catch (Exception e) {
            return null;
        }
    }

    /** True when the address is inside a block the program holds, so a device access is not meant. */
    public boolean inImage(long v, AddressSpace space) {
        Address a = addr(space, v);
        return a != null && memory.contains(a);
    }

    private AddressSpace space(PcodeOp op) {
        return program.getAddressFactory().getAddressSpace((int) op.getInput(0).getOffset());
    }

    // A constant address wraps to the width of the space it names: a sign-extended 32-bit pointer
    // loaded into a 64-bit register addresses a 32-bit space.
    private static Val address(Val a, AddressSpace space) {
        long max = space.getMaxAddress().getOffset();
        if (a.choices != null) {
            TreeSet<Long> set = new TreeSet<>();
            for (long c : a.choices) set.add(c & max);
            return choose(set, a.loads);
        }
        if (!a.known && !a.partial) return a;
        return new Val(a.known, a.partial, a.value & max, a.source, a.indexed, a.loads);
    }

    private static final Map<Integer, String> USE_OPS = new HashMap<>();
    static {
        USE_OPS.put(PcodeOp.INT_AND, "and"); USE_OPS.put(PcodeOp.INT_OR, "or"); USE_OPS.put(PcodeOp.INT_XOR, "xor");
        USE_OPS.put(PcodeOp.INT_LEFT, "shl"); USE_OPS.put(PcodeOp.INT_RIGHT, "shr"); USE_OPS.put(PcodeOp.INT_SRIGHT, "sar");
        USE_OPS.put(PcodeOp.INT_ADD, "add"); USE_OPS.put(PcodeOp.INT_SUB, "sub"); USE_OPS.put(PcodeOp.INT_MULT, "mul");
        USE_OPS.put(PcodeOp.INT_EQUAL, "eq"); USE_OPS.put(PcodeOp.INT_NOTEQUAL, "ne");
        USE_OPS.put(PcodeOp.INT_LESS, "ltu"); USE_OPS.put(PcodeOp.INT_LESSEQUAL, "leu");
        USE_OPS.put(PcodeOp.INT_SLESS, "lt"); USE_OPS.put(PcodeOp.INT_SLESSEQUAL, "le");
    }
    private static final Map<String, String> FLIP = Map.of("ltu", "gtu", "leu", "geu", "lt", "gt", "le", "ge");

    // A loaded value (not a known one) met with a constant in one operation: the operation names the constant side.
    private void reportUse(Address site, PcodeOp op, Val a, Val b, Listener l) {
        String name = USE_OPS.get(op.getOpcode());
        if (name == null || op.getNumInputs() != 2) return;
        boolean constB = b.known && !a.known && !a.loads.isEmpty();
        boolean constA = a.known && !b.known && !b.loads.isEmpty();
        if (!constB && !constA) return;
        Val loaded = constB ? a : b;
        long c = constB ? b.value : a.value;
        // A register move (x + 0, x | 0) is not a use.
        if (c == 0 && (name.equals("add") || name.equals("sub") || name.equals("or") || name.equals("xor") || name.equals("shl")
            || name.equals("shr") || name.equals("sar"))) return;
        if (constA) {
            if (name.equals("sub") || name.equals("shl") || name.equals("shr") || name.equals("sar")) return;  // constant OP value
            if (FLIP.containsKey(name)) name = FLIP.get(name);
        }
        int size = op.getInput(constB ? 1 : 0).getSize();
        if (name.equals("add") && size < 8 && (c & (1L << (8 * size - 1))) != 0) { name = "sub"; c = mask(-c, size); }
        else if (name.equals("add") && size == 8 && c < 0) { name = "sub"; c = -c; }
        l.use(site, name, c, loaded.loads);
    }

    // An addressing mode's own add: its temporary reaches a LOAD or STORE address in the same instruction, perhaps
    // through copies. Not a use of the base.
    private static boolean addressTemp(PcodeOp[] ops, PcodeOp op) {
        Varnode out = op.getOutput();
        if (out == null || !out.isUnique()) return false;
        Set<Varnode> temps = new HashSet<>();
        temps.add(out);
        for (PcodeOp o : ops) {
            int c = o.getOpcode();
            if ((c == PcodeOp.COPY || c == PcodeOp.INT_ZEXT || c == PcodeOp.INT_SEXT || c == PcodeOp.SUBPIECE)
                && temps.contains(o.getInput(0)) && o.getOutput().isUnique()) temps.add(o.getOutput());
            else if ((c == PcodeOp.LOAD || c == PcodeOp.STORE) && temps.contains(o.getInput(1))) return true;
        }
        return false;
    }

    private void step(Function f, Instruction in, Listener l) {
        boolean guarded = false;
        PcodeOp[] ops = in.getPcode(true);
        if (seeds != null && seeds.streams) openStream(in);
        for (PcodeOp op : ops) {
            int opc = op.getOpcode();
            // A branch's p-code carries its delay slot's memory access: report it where the instruction is.
            Address site = in.getDelaySlotDepth() > 0 && (opc == PcodeOp.LOAD || opc == PcodeOp.STORE)
                ? in.getAddress().add(in.getLength()) : op.getSeqnum().getTarget();
            Varnode out = op.getOutput();
            // Whatever follows a conditional branch inside one instruction runs only on one path: a predicated
            // IA-64 instruction, a MIPS branch-likely delay slot.
            // A branch-likely's delay slot runs on the taken edge alone, so the two edges get their own states.
            if (seeds != null && opc == PcodeOp.CBRANCH && in.getDelaySlotDepth() > 0 && in.getFlowType().isJump()) {
                notTaken = new HashMap<>(state);
                continue;
            }
            // bgezall zero always calls, so its "likely" delay slot always runs
            if (seeds != null && opc == PcodeOp.CBRANCH && in.getFlowType().isCall()
                && java.util.Arrays.toString(in.getOpObjects(0)).equals("[zero]")) continue;
            if (opc == PcodeOp.CBRANCH) { guarded = true; continue; }
            if (opc == PcodeOp.BRANCH && op.getInput(0).isConstant()) continue;
            if (opc == PcodeOp.BRANCH) {
                Address t = op.getInput(0).getAddress();
                Function g = program.getFunctionManager().getFunctionAt(t);
                if (g != null && !g.equals(f)) l.tail(site, t);
                continue;
            }
            if (opc == PcodeOp.CALL) {
                callee = name(op.getInput(0).getAddress());
                l.call(site, op.getInput(0).getAddress(), null);
                continue;
            }
            if (opc == PcodeOp.CALLIND) {
                Val t = read(op.getInput(0));
                Address at = t.known ? addr(program.getAddressFactory().getDefaultAddressSpace(), t.value) : null;
                callee = at == null ? null : name(at);
                l.call(site, null, t);
                continue;
            }
            if (opc == PcodeOp.RETURN) {
                l.returned(register("v0"));
                continue;
            }
            if (opc == PcodeOp.STORE) {
                Val a = address(read(op.getInput(1)), space(op));
                Val v = read(op.getInput(2));
                l.store(site, a, v, op.getInput(2).getSize(), block);
                Varnode slot = stackSlot(a, op.getInput(2).getSize());
                if (slot != null) write(slot, v, guarded);
                continue;
            }
            if (opc == PcodeOp.LOAD) {
                AddressSpace space = space(op);
                Val a = address(read(op.getInput(1)), space);
                int size = out.getSize();
                l.load(site, a, size);
                long s = site.getOffset();
                loadBlock.put(s, block);
                Set<Long> loads = Collections.singleton(s);  // where a pointer came from locates this word, it is not a source of it
                Val v;
                Address at = a.known ? addr(space, a.value) : null;
                try {
                    if (at != null && readOnly(at) && memory.contains(at.add(size - 1))) {
                        v = new Val(true, false, word(at, size), a.value, false, loads);
                    } else if (a.partial && addr(space, a.value) != null && readOnly(addr(space, a.value))) {
                        v = new Val(false, false, 0, a.value, true, loads);
                    } else {
                        v = new Val(false, false, 0, -1, false, loads);
                    }
                } catch (Exception e) {
                    v = new Val(false, false, 0, -1, false, loads);
                }
                Val from = seeds == null ? null : pointerFrom(f, in, a, size);
                if (from != null) {
                    v = new Val(false, false, from.value, -1, false, loads);
                    v.window = from.window;
                }
                Varnode slot = stackSlot(a, size);
                Slot saved = slot == null ? null : state.get(key(slot));
                if (saved != null) v = saved.val;
                if (v.known) l.constant(site, v.value);
                if (v.known && !guarded && out.isRegister()) l.written(site, v.value);
                write(out, v, guarded);
                continue;
            }
            if (out == null) continue;
            Val a = op.getNumInputs() > 0 ? read(op.getInput(0)) : UNKNOWN;
            Val b = op.getNumInputs() > 1 ? read(op.getInput(1)) : UNKNOWN;
            if (!addressTemp(ops, op)) reportUse(site, op, a, b, l);
            Val r = fold(op, out.getSize(), a, b);
            if (r.known && !guarded && (op.getInput(0).isConstant() || !(opc == PcodeOp.COPY || opc == PcodeOp.INT_ZEXT
                || opc == PcodeOp.INT_SEXT || opc == PcodeOp.SUBPIECE))) l.constant(site, r.value);
            if (out.isRegister() && r.window != null && r.window.startsWith(STREAM))
                streamEnd.merge(r.window, signed(r.value, out.getSize()), Math::max);
            if (r.known && !guarded && out.isRegister()) l.written(site, r.value);
            write(out, r, guarded);
        }
    }
}
