// Decompile every function of the current program with the program's own decompiler options
// (read-only flags respected) and write NAME.json (counts) and NAME.c (the C) to the directory
// given as the first script argument.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import java.io.*;

public class MeasureDecomp extends GhidraScript {
	private static int count(String text, String needle) {
		int n = 0;
		for (int i = text.indexOf(needle); i >= 0; i = text.indexOf(needle, i + needle.length())) {
			n++;
		}
		return n;
	}

	@Override
	public void run() throws Exception {
		File dir = new File(getScriptArgs()[0]);
		dir.mkdirs();
		DecompInterface di = new DecompInterface();
		DecompileOptions opts = new DecompileOptions();
		opts.grabFromProgram(currentProgram);
		opts.setRespectReadOnly(true);
		di.setOptions(opts);
		di.openProgram(currentProgram);
		int functions = 0, attempted = 0, failed = 0, timedOut = 0;
		int tables = 0, switches = 0, unrecovered = 0, computedJumps = 0;
		String name = currentProgram.getName();
		try (PrintWriter w = new PrintWriter(new FileWriter(new File(dir, name + ".c")))) {
			FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
			while (it.hasNext() && !monitor.isCancelled()) {
				Function fn = it.next();
				if (fn.isExternal()) {
					continue;
				}
				functions++;
				if (fn.isThunk()) {
					continue;
				}
				attempted++;
				DecompileResults r = di.decompileFunction(fn, 120, monitor);
				w.println("//// FUNC " + fn.getEntryPoint() + " " + fn.getName());
				if (!r.decompileCompleted()) {
					failed++;
					if (r.isTimedOut()) {
						timedOut++;
					}
					w.println("//// FAILED " + r.getErrorMessage());
					continue;
				}
				String c = r.getDecompiledFunction().getC();
				w.print(c);
				switches += count(c, "switch(");
				unrecovered += count(c, "UNRECOVERED_JUMPTABLE");
				HighFunction hf = r.getHighFunction();
				if (hf != null && hf.getJumpTables() != null) {
					tables += hf.getJumpTables().length;
				}
				InstructionIterator ii = currentProgram.getListing().getInstructions(fn.getBody(), true);
				while (ii.hasNext()) {
					Instruction in = ii.next();
					if (in.getFlowType().isJump() && in.getFlowType().isComputed()) {
						computedJumps++;
					}
				}
			}
		}
		try (PrintWriter j = new PrintWriter(new FileWriter(new File(dir, name + ".json")))) {
			j.printf("{\"program\": \"%s\", \"functions\": %d, \"attempted\": %d, \"failed\": %d, " +
				"\"timed_out\": %d, \"switch\": %d, \"jump_tables\": %d, \"computed_jumps\": %d, " +
				"\"unrecovered_jumptable\": %d}%n", name, functions, attempted, failed, timedOut,
				switches, tables, computedJumps, unrecovered);
		}
		di.dispose();
	}
}
