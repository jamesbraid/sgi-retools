// @category RE
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import java.io.PrintWriter;
public class BudgetOptionsProbe extends GhidraScript {
    protected void run() throws Exception {
        DecompInterface di = ReDecompBudget.fromEnvironment().open(currentProgram);
        DecompileOptions options = di.getOptions();
        try (PrintWriter out = new PrintWriter(getScriptArgs()[0])) {
            out.println("respectReadOnly\t" + (options != null && options.isRespectReadOnly()));
        }
        di.dispose();
    }
}
