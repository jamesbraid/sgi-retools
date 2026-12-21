// Write the program's memory blocks, labels, functions and defined data, one per line: kind, then fields.
// Args: OUTFILE
// @category MIPS
import java.io.PrintWriter;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;

public class DumpProgram extends GhidraScript {
	@Override
	protected void run() throws Exception {
		try (PrintWriter out = new PrintWriter(getScriptArgs()[0])) {
			for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
				out.printf("block\t%s\t%s\t%d\t%s%s%s%s%n", b.getName(), b.getStart(), b.getSize(), b.isRead() ? "r" : "",
					b.isWrite() ? "w" : "", b.isExecute() ? "x" : "", b.isInitialized() ? "" : "-");
			}
			for (Symbol s : currentProgram.getSymbolTable().getAllSymbols(true)) {
				if (s.getSource() == SourceType.IMPORTED) {
					out.printf("label\t%s\t%s%n", s.getAddress(), s.getName());
				}
			}
			for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
				out.printf("function\t%s\t%s%n", f.getEntryPoint(), f.getName());
			}
			for (Data d : currentProgram.getListing().getDefinedData(true)) {
				out.printf("data\t%s\t%d\t%s%n", d.getAddress(), d.getLength(), d.getDataType().getName());
			}
		}
	}
}
