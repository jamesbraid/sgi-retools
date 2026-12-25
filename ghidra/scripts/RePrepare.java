// What the flow walk needs before it reads a program: immediates Ghidra left unrelocated, functions at the
// addresses the caller names, and functions over code nothing reached. Used by ReXrefExport's seed lines
// "hi16 SECTION OFFSET SYMBOL ADDEND", "function SECTION|- OFFSET NAME" and "fill [SECTION]...".
// @category RE
import ghidra.program.model.listing.Data;
import ghidra.program.model.data.Undefined;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.task.TaskMonitor;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

public final class RePrepare {
    private RePrepare() {}

    private static Address at(Program program, String section, long offset) {
        if (section.equals("-")) {
            AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
            return space.getAddress(space.getSize() == 32 ? offset & 0xffffffffL : offset);
        }
        MemoryBlock b = program.getMemory().getBlock(section);
        return b == null ? null : b.getStart().add(offset);
    }

    /** Sets the upper half a lui loads to the one its HI16 relocation asks for. */
    public static void hi16(Program program, List<String[]> seeds, TaskMonitor monitor) throws Exception {
        for (String[] s : seeds) {
            Address a = at(program, s[0], Long.parseUnsignedLong(s[1]));
            MemoryBlock named = s[2].startsWith(".") ? program.getMemory().getBlock(s[2]) : null;
            Address target = named == null ? null : named.getStart();
            if (target == null)
                for (Symbol x : program.getSymbolTable().getSymbols(s[2])) {
                    target = x.getAddress();
                    break;
                }
            if (a == null || target == null) continue;
            long high = (target.getOffset() + Long.parseLong(s[3]) + 0x8000) >> 16 & 0xffff;
            int word = program.getMemory().getInt(a);
            if (word >>> 26 != 0xf || (word & 0xffff) == high) continue;
            Instruction in = program.getListing().getInstructionAt(a);
            // clearing a delay slot clears its branch too, so both are disassembled again
            Address from = in != null && in.isInDelaySlot() ? a.subtract(4) : a;
            program.getListing().clearCodeUnits(from, a.add(3), false);
            program.getMemory().setInt(a, word & 0xffff0000 | (int) high);
            if (in != null) new DisassembleCommand(from, new AddressSet(from, a.add(3)), false).applyTo(program, monitor);
        }
    }

    // A routine starting inside another's body takes its tail, unless a branch from the earlier part enters there.
    private static void create(Program program, Address a, String name, TaskMonitor monitor) throws Exception {
        Function holder = program.getFunctionManager().getFunctionContaining(a);
        if (holder != null && holder.getEntryPoint().equals(a)) {
            if (name != null && holder.getSymbol().getSource() == SourceType.DEFAULT)
                holder.setName(name, SourceType.IMPORTED);
            return;
        }
        if (holder != null) {
            for (Reference r : program.getReferenceManager().getReferencesTo(a))
                if (r.getReferenceType().isJump() && holder.getBody().contains(r.getFromAddress())) return;
            // a body can reach back before its entry, which it must keep
            Address end = a.compareTo(holder.getEntryPoint()) < 0 ? holder.getEntryPoint().previous()
                : holder.getBody().getMaxAddress();
            holder.setBody(holder.getBody().subtract(new AddressSet(a, end)));
        }
        if (program.getListing().getInstructionAt(a) == null)
            new DisassembleCommand(a, null, true).applyTo(program, monitor);
        if (program.getListing().getInstructionAt(a) == null) return;
        CreateFunctionCmd make = new CreateFunctionCmd(name, a, null, SourceType.IMPORTED);
        make.applyTo(program, monitor);
    }

    /** Makes a function at each named address, in address order. */
    public static void functions(Program program, List<String[]> seeds, TaskMonitor monitor) throws Exception {
        for (String[] s : seeds) {
            monitor.checkCancelled();
            Address a = at(program, s[0], Long.parseUnsignedLong(s[1]));
            if (a != null && program.getMemory().contains(a)) create(program, a, s.length > 2 ? s[2] : null, monitor);
        }
    }

    /** Makes a function of every run of executable words that belongs to none, such as a stripped image's.
     *  Given section names, only those blocks count. */
    public static void fill(Program program, List<String> code, TaskMonitor monitor) throws Exception {
        // dead words inside a routine are holes in its body; a function there would take the rest of it
        AddressSet spans = new AddressSet();
        TreeMap<Address, Function> owners = new TreeMap<>();
        for (Function f : program.getFunctionManager().getFunctions(true))
            if (!f.isExternal()) spans.add(f.getEntryPoint(), f.getBody().getMaxAddress());
        // Code in a hole, such as a switch case behind an unresolved jump table, belongs to the routine around
        // it. A raw image can hold data there, so only words already read as instructions count in one.
        AddressSet holes = new AddressSet();
        for (MemoryBlock b : program.getMemory().getBlocks()) {
            if (!b.isExecute() || !b.isInitialized() || !code.isEmpty() && !code.contains(b.getName())) continue;
            for (long o = 0; o + 4 <= b.getSize(); o += 4) {
                monitor.checkCancelled();
                Address a = b.getStart().add(o);
                if (program.getMemory().getInt(a) == 0) continue;
                Instruction in = program.getListing().getInstructionAt(a);
                if (spans.contains(a)) {
                    if (in != null || !code.isEmpty()) holes.add(a, a.add(3));
                    continue;
                }
                if (in != null && in.isInDelaySlot()) continue;
                // analysis types a word of a named code section as data when something reads it, such as
                // the code that copies a stub into the exception vectors
                for (Address d = a; !code.isEmpty() && b.contains(d); d = d.add(4)) {
                    Data read = program.getListing().getDefinedDataContaining(d);
                    if (read == null || !Undefined.isUndefined(read.getDataType())) break;
                    program.getListing().clearCodeUnits(d, d.add(3), false);
                }
                create(program, a, null, monitor);
                Function made = program.getFunctionManager().getFunctionAt(a);
                if (made != null) spans.add(a, made.getBody().getMaxAddress());
            }
        }
        for (Function f : program.getFunctionManager().getFunctions(true))
            if (!f.isExternal()) {
                holes.delete(f.getBody());
                owners.put(f.getEntryPoint(), f);
            }
        Map<Function, AddressSet> taken = new LinkedHashMap<>();
        for (Address a : holes.getAddresses(true)) {
            monitor.checkCancelled();
            if (a.getOffset() % 4 != 0) continue;
            if (program.getListing().getInstructionAt(a) == null)
                new DisassembleCommand(a, holes, true).applyTo(program, monitor);
            Instruction in = program.getListing().getInstructionAt(a);
            var owner = owners.floorEntry(a);
            if (in != null && owner != null) taken.computeIfAbsent(owner.getValue(), f -> new AddressSet()).add(in.getMinAddress(), in.getMaxAddress());
        }
        for (var e : taken.entrySet()) e.getKey().setBody(e.getKey().getBody().union(e.getValue()));
    }
}
