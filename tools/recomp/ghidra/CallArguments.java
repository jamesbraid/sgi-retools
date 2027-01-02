// Gives indirect calls the argument count the instructions set up, each no wider than its register.
// Reads calls.tsv beside this script: call address, argument count; and variadics.tsv: routine, fixed parameters.
// @category recomp
import java.io.File;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.AbstractIntegerDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.LongDataType;
import ghidra.program.model.data.LongLongDataType;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.ParameterDefinitionImpl;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.data.Undefined4DataType;
import ghidra.program.model.data.Undefined8DataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Reference;

public class CallArguments extends GhidraScript {
    @Override
    public void run() throws Exception {
        File calls = new File(getSourceFile().getParentFile().getAbsolutePath(), "calls.tsv");
        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        List<String[]> waiting = Files.readAllLines(calls.toPath()).stream().map(line -> line.split("\t")).collect(Collectors.toList());
        // o32 addresses and arguments are both four bytes, n64 eight
        boolean wide = currentProgram.getDefaultPointerSize() == 8;
        DataType word = wide ? Undefined8DataType.dataType : Undefined4DataType.dataType;
        // the most arguments each call has shown: pinning one call can make Ghidra drop another's
        Map<String, Integer> counts = new HashMap<>();
        Set<String> pinned = new HashSet<>();
        int before;
        do {
            before = pinned.size();
            Function function = null;
            HighFunction high = null;
            for (String[] field : waiting) {
                Address at = toAddr(Long.parseUnsignedLong(field[0], 16));
                Function owner = getFunctionContaining(at);
                if (owner == null || pinned.contains(field[0])) {
                    continue;
                }
                if (!owner.equals(function)) {
                    function = owner;
                    high = decompiler.decompileFunction(function, 60, monitor).getHighFunction();
                }
                if (high == null) {
                    continue;
                }
                PcodeOp call = null;
                for (var ops = high.getPcodeOps(at); ops.hasNext();) {
                    PcodeOp op = ops.next();
                    if (op.getOpcode() == PcodeOp.CALLIND) {
                        call = op;
                    }
                }
                if (call == null) {
                    continue;
                }
                int count = Math.max(counts.getOrDefault(field[0], Integer.parseInt(field[1])), call.getNumInputs() - 1);
                counts.put(field[0], count);
                // under o32 a later pass may still widen an argument, so every signature is pinned there
                boolean needsOverride = !wide || count != call.getNumInputs() - 1;
                ParameterDefinition[] parameters = new ParameterDefinition[count];
                for (int i = 0; i < count; i++) {
                    DataType type = i + 1 < call.getNumInputs() ? call.getInput(i + 1).getHigh().getDataType() : word;
                    // an o32 register reads as eight bytes, but passes four
                    type = type.getLength() > word.getLength() ? word : type;
                    if (wide && type.getLength() < word.getLength()
                            && (type instanceof AbstractIntegerDataType || Undefined.isUndefined(type))) {
                        type = word();
                        needsOverride = true;
                    }
                    parameters[i] = new ParameterDefinitionImpl("a" + i, type, null);
                }
                if (!needsOverride) {
                    continue;
                }
                FunctionDefinitionDataType signature = new FunctionDefinitionDataType("indirect" + field[0]);
                signature.setArguments(parameters);
                DataType result = call.getOutput() == null ? word : call.getOutput().getHigh().getDataType();
                signature.setReturnType(result.getLength() > word.getLength() ? word : result);
                HighFunctionDBUtil.writeOverride(function, at, signature);
                pinned.add(field[0]);
            }
        } while (pinned.size() > before);
        int given = pinned.size();
        println("CallArguments: " + given + " indirect call signatures corrected");
        File variadics = new File(calls.getParentFile(), "variadics.tsv");
        List<String> formatCalls = new ArrayList<>();
        println("CallArguments: " + formatted(decompiler, variadics, formatCalls) + " calls given the arguments their format names");
        Files.write(new File(calls.getParentFile(), "format-calls.tsv").toPath(), formatCalls);
        decompiler.dispose();
    }

    /** Gives calls to printf-like routines the arguments their literal format converts. */
    private int formatted(DecompInterface decompiler, File variadics, List<String> formatCalls) throws Exception {
        int given = 0;
        Map<Address, Integer> prepared = new HashMap<>();
        File registers = new File(variadics.getParentFile(), "variadic-registers.tsv");
        if (registers.isFile()) {
            for (String line : Files.readAllLines(registers.toPath())) {
                String[] field = line.split("\t");
                prepared.put(toAddr(Long.parseUnsignedLong(field[0], 16)), Integer.parseInt(field[1]));
            }
        }
        // the facts know which routines are variadic; the program does not always
        for (String line : Files.readAllLines(variadics.toPath())) {
            String[] field = line.split("\t");
            Function callee = getFunctionAt(toAddr(Long.parseUnsignedLong(field[0], 16)));
            int fixed = Integer.parseInt(field[1]);
            if (callee == null) {
                continue;
            }
            for (Reference reference : getReferencesTo(callee.getEntryPoint())) {
                Address at = reference.getFromAddress();
                Function owner = getFunctionContaining(at);
                if (owner == null || !reference.getReferenceType().isCall()) {
                    continue;
                }
                HighFunction high = decompiler.decompileFunction(owner, 60, monitor).getHighFunction();
                if (high == null) {
                    continue;
                }
                for (var ops = high.getPcodeOps(at); ops.hasNext();) {
                    PcodeOp call = ops.next();
                    // the format is the last fixed parameter; input 0 is the target
                    if (call.getOpcode() != PcodeOp.CALL || call.getNumInputs() <= fixed) {
                        continue;
                    }
                    Varnode formatValue = call.getInput(fixed);
                    String format = text(formatValue);
                    boolean fromGpSlot = format == null && currentProgram.getDefaultPointerSize() == 8;
                    if (fromGpSlot) {
                        Long address = formatAddress(high, formatValue, at, 8);
                        format = address == null ? null : textAt(address);
                    }
                    List<DataType> converted = format == null ? List.of() : conversions(format);
                    int count = format == null ? prepared.getOrDefault(at, 0) : fixed + converted.size();
                    // In n64 each argument named by the format occupies one register slot.
                    boolean wide = currentProgram.getDefaultPointerSize() == 8;
                    // Calls can hide a stack slot's constant behind memory effects.
                    if (format == null && (!formatValue.getAddress().isStackAddress() || count <= Math.max(fixed, call.getNumInputs() - 1))) {
                        // Left unpinned, a narrow argument loses the sign its register carries.
                        if (!wide || !narrow(call, fixed)) {
                            continue;
                        }
                        count = call.getNumInputs() - 1;
                    }
                    boolean exact = format != null && fixesCount(format);
                    if (wide && exact && count > 0) {
                        formatCalls.add("0x" + Long.toUnsignedString(at.getOffset(), 16) + "\t" + count);
                    }
                    if (format != null && fromGpSlot && (count <= call.getNumInputs() - 1 || !exact)) {
                        continue;
                    }
                    // pinned even when it has them all here: a later pass can drop one
                    if (count == 0 || !wide && call.getNumInputs() - 1 > count && !exact) {
                        continue;
                    }
                    // Keep the existing arguments when the format uses an unknown conversion.
                    if (!exact) {
                        count = Math.max(count, call.getNumInputs() - 1);
                    }
                    ParameterDefinition[] parameters = new ParameterDefinition[count];
                    for (int i = 0; i < count; i++) {
                        // a fixed parameter the program lacks is a word
                        DataType type = i < fixed ? (i < callee.getParameterCount() ? callee.getParameter(i).getDataType() : word())
                            : i - fixed < converted.size() ? converted.get(i - fixed) : word();
                        parameters[i] = new ParameterDefinitionImpl("a" + i, type, null);
                    }
                    FunctionDefinitionDataType signature = new FunctionDefinitionDataType("format" + at, currentProgram.getDataTypeManager());
                    signature.setArguments(parameters);
                    // o32 passes a 64-bit value in an even pair of registers
                    if (!wide && converted.contains(LongLongDataType.dataType)) {
                        signature.setCallingConvention("__wideargs");
                    }
                    signature.setReturnType(call.getOutput() == null ? VoidDataType.dataType : callee.getReturnType());
                    HighFunctionDBUtil.writeOverride(owner, at, signature);
                    given++;
                }
            }
        }
        return given;
    }

    private boolean narrow(PcodeOp call, int fixed) {
        for (int i = fixed + 1; i < call.getNumInputs(); i++) {
            if (call.getInput(i).getSize() < 8) {
                return true;
            }
        }
        return false;
    }

    // signed and register-wide, or a sign-extended halfword is cut back to an unsigned load
    private DataType word() {
        return currentProgram.getDefaultPointerSize() == 8 ? LongDataType.dataType : Undefined4DataType.dataType;
    }

    /** Whether the format's conversions are all known, so that they fix the arguments. */
    private boolean fixesCount(String format) {
        String rest = format.replace("%%", "");
        return rest.length() - rest.replace("%", "").length() == CONVERSION.matcher(rest).results().count();
    }

    /** The string a constant pointer argument points at. */
    private String text(Varnode value) throws Exception {
        for (int depth = 0; depth < 4 && value != null && !value.isConstant(); depth++) {
            PcodeOp def = value.getDef();
            // Ghidra spells a global's address as an offset from zero, or as a cast or copy of the constant
            value = def == null ? null : def.getInput(def.getOpcode() == PcodeOp.PTRSUB ? 1 : 0);
        }
        if (value == null || !value.isConstant()) {
            return null;
        }
        return textAt(value.getOffset());
    }

    private Long formatAddress(HighFunction high, Varnode value, Address at, int depth) throws Exception {
        if (value == null || depth == 0) return null;
        if (value.isConstant()) return value.getOffset();
        if (value.isAddress() && value.isInput()) {
            return initialGpPointer(value.getAddress(), at, value.getSize());
        }
        PcodeOp def = value.getDef();
        if (def == null) return null;
        switch (def.getOpcode()) {
            case PcodeOp.COPY:
            case PcodeOp.CAST:
                return formatAddress(high, def.getInput(0), at, depth - 1);
            case PcodeOp.MULTIEQUAL:
                Long common = formatAddress(high, def.getInput(0), at, depth - 1);
                if (common == null) return null;
                for (int i = 1; i < def.getNumInputs(); i++) {
                    if (!common.equals(formatAddress(high, def.getInput(i), at, depth - 1))) return null;
                }
                return common;
            case PcodeOp.INDIRECT:
                // Ghidra marks the same RAM value as possibly changed across a call.
                PcodeOp effect = high.getOpRef((int) def.getInput(1).getOffset());
                Varnode previous = def.getInput(0);
                if (effect == null || (effect.getOpcode() != PcodeOp.CALL && effect.getOpcode() != PcodeOp.CALLIND)
                        || !value.isAddress() || !value.getAddress().equals(previous.getAddress())) return null;
                return formatAddress(high, previous, at, depth - 1);
            case PcodeOp.INT_ADD:
            case PcodeOp.PTRSUB:
            case PcodeOp.PTRADD:
                if (!def.getInput(1).isConstant()) return null;
                long offset = def.getInput(1).getOffset();
                if (def.getOpcode() == PcodeOp.PTRADD) {
                    if (!def.getInput(2).isConstant()) return null;
                    offset *= def.getInput(2).getOffset();
                }
                Long base = formatAddress(high, def.getInput(0), at, depth - 1);
                return base == null ? null : base + offset;
            default:
                return null;
        }
    }

    private Long initialGpPointer(Address slot, Address at, int size) throws Exception {
        if (size != 8) return null;
        Register gp = currentProgram.getRegister("gp");
        if (gp == null) return null;
        var base = currentProgram.getProgramContext().getValue(gp, at, false);
        if (base == null) return null;
        long displacement = slot.getOffset() - base.longValue();
        if (displacement < Short.MIN_VALUE || displacement > Short.MAX_VALUE) return null;
        // The initial table identifies the format's arity. The emitted expression still reads the slot.
        var block = currentProgram.getMemory().getBlock(slot);
        if (block == null || !block.isInitialized() || block.isVolatile() || !block.contains(slot.add(size - 1))) return null;
        return getLong(slot);
    }

    private String textAt(long address) throws Exception {
        Address at = toAddr(address);
        // A PROM loaded at its uncached address passes strings by their cached one.
        if (!currentProgram.getMemory().contains(at)) {
            at = toAddr(address ^ 0x20000000L);
        }
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < 512; i++, at = at.add(1)) {
            if (!currentProgram.getMemory().contains(at)) {
                return null;
            }
            byte b = getByte(at);
            if (b == 0) {
                return out.toString();
            }
            out.append((char) (b & 0xff));
        }
        return null;
    }

    private static final Pattern CONVERSION = Pattern.compile("%%|%[-+ #0]*(\\*|\\d+)?(\\.(\\*|\\d+))?[hlL]*[diouxXycCHMSspPbrR]");

    /** The type of each argument the format converts. */
    private List<DataType> conversions(String format) {
        Matcher m = CONVERSION.matcher(format);
        List<DataType> types = new ArrayList<>();
        while (m.find()) {
            if (m.group().equals("%%")) {
                continue;
            }
            m.group().chars().filter(c -> c == '*').forEach(c -> types.add(word()));
            char conversion = m.group().charAt(m.group().length() - 1);
            if (conversion == 'C') {
                continue;
            }
            boolean pair = currentProgram.getDefaultPointerSize() == 4 && m.group().contains("ll");
            types.add(pair ? LongLongDataType.dataType : word());
            // the PROM's %r, %R and %b each take a value and the table that names its bits
            if ("rRb".indexOf(conversion) >= 0) {
                types.add(word());
            }
        }
        return types;
    }
}
