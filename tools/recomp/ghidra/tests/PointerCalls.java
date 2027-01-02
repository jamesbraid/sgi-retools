// Before CallArguments: make the routine of synthetic.py, and with the argument "print" or "print-varargs" the routine it calls. With the
// argument "check", print its C after.
// @category recomp
import java.math.BigInteger;
import ghidra.app.cmd.function.ApplyFunctionSignatureCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.ParameterDefinitionImpl;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.symbol.SourceType;

public class PointerCalls extends GhidraScript {
    @Override
    public void run() throws Exception {
        var from = currentProgram.getMinAddress();
        if (getScriptArgs().length > 0 && getScriptArgs()[0].equals("check")) {
            var decompiler = new DecompInterface();
            decompiler.openProgram(currentProgram);
            println(decompiler.decompileFunction(getFunctionAt(from), 60, monitor).getDecompiledFunction().getC());
            return;
        }
        var to = currentProgram.getMaxAddress();
        currentProgram.getProgramContext().setValue(currentProgram.getRegister("gp"), from, to, BigInteger.valueOf(0x88010000L));
        for (var at = from; at.compareTo(to) < 0; at = at.add(4)) {
            disassemble(at);
        }
        // "print": f ends at 0x40, where a routine print of two instructions starts
        var end = getScriptArgs().length > 0 ? from.add(0x3f) : to;
        currentProgram.getFunctionManager().createFunction("f", from, new AddressSet(from, end), SourceType.USER_DEFINED);
        if (end.equals(to)) return;
        var print = currentProgram.getFunctionManager().createFunction("print", end.add(1), new AddressSet(end.add(1), end.add(8)), SourceType.USER_DEFINED);
        if (getScriptArgs()[0].equals("print-varargs")) {
            var signature = new FunctionDefinitionDataType("print");
            signature.setArguments(new ParameterDefinition[] {
                new ParameterDefinitionImpl("format", new PointerDataType(CharDataType.dataType), null)
            });
            signature.setVarArgs(true);
            signature.setReturnType(VoidDataType.dataType);
            new ApplyFunctionSignatureCmd(print.getEntryPoint(), signature, SourceType.USER_DEFINED).applyTo(currentProgram, monitor);
        }
    }
}
