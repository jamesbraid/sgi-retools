// Make the image read-only, as the PROM import does, and create a function at each address listed in a
// file (one 0x... address a line), last entry first, so a routine that runs on into the next stops there.
// A line "string 0x..." makes a string there instead; "literals 0x..." makes the rest a writable .lit8 and
// "data 0x..." the rest a .data block, and "word 0x..." a word read as data, as analysis leaves one.
// With a second argument, the function there takes two 32-bit parameters, which -noanalysis would not infer.
// Args: FUNCTIONS_FILE [TWO_PARAMETER_FUNCTION]
// @category RE
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.Undefined4DataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public class FixtureSetup extends GhidraScript {
    @Override
    protected void run() throws Exception {
        for (MemoryBlock b : currentProgram.getMemory().getBlocks()) b.setWrite(false);
        List<Long> entries = new ArrayList<>();
        List<Long> strings = new ArrayList<>();
        for (String line : Files.readAllLines(Paths.get(getScriptArgs()[0]))) {
            if (line.startsWith("literals ")) {
                var at = toAddr(Long.decode(line.substring(9).trim()));
                var memory = currentProgram.getMemory();
                memory.split(memory.getBlock(at), at);
                memory.getBlocks()[0].setName(".text");
                memory.getBlock(at).setName(".lit8");
                memory.getBlock(at).setWrite(true);
            }
            else if (line.startsWith("data ")) {
                var at = toAddr(Long.decode(line.substring(5).trim()));
                var memory = currentProgram.getMemory();
                memory.split(memory.getBlock(at), at);
                memory.getBlock(at).setName(".data");
            }
            else if (line.startsWith("word "))
                createData(toAddr(Long.decode(line.substring(5).trim())), Undefined4DataType.dataType);
            else if (line.startsWith("string ")) strings.add(Long.decode(line.substring(7).trim()));
            else if (!line.trim().isEmpty()) entries.add(Long.decode(line.trim()));
        }
        for (long a : strings) createAsciiString(toAddr(a));
        Collections.reverse(entries);
        for (long e : entries) {
            disassemble(toAddr(e));
            createFunction(toAddr(e), null);
        }
        if (getScriptArgs().length > 1) {
            Function f = getFunctionAt(toAddr(Long.decode(getScriptArgs()[1])));
            List<Variable> params = new ArrayList<>();
            for (int i = 0; i < 2; i++) params.add(new ParameterImpl("a" + i, IntegerDataType.dataType, currentProgram));
            f.replaceParameters(params, Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.USER_DEFINED);
        }
    }
}
