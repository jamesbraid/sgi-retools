// Lay out one program of an unpacked SGI PROM image: its memory blocks, and the labels, data and functions the
// facts step found. The files come from tools/prom/ghidra_plan.py: blocks.tsv (name, address, length,
// permissions, file or - for zero-filled) and labels.tsv (address, kind, size, name, comment). Run as a
// pre-script on a BinaryLoader import of the first block's file, at that block's address.
// Args: DIR (holding blocks.tsv, labels.tsv and the block files)
// @category MIPS
import java.io.ByteArrayInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.*;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.SourceType;

public class SgiPromImport extends GhidraScript {
	Memory mem;
	Path dir;

	@Override
	protected void run() throws Exception {
		dir = Paths.get(getScriptArgs()[0]);
		mem = currentProgram.getMemory();
		blocks();
		int[] n = labels();
		println(String.format("SgiPromImport: %d blocks, %d labels, %d data items, %d functions",
			mem.getBlocks().length, n[0], n[1], n[2]));
	}

	void blocks() throws Exception {
		List<String[]> rows = rows("blocks.tsv");
		MemoryBlock[] loaded = mem.getBlocks();
		if (loaded.length != 1) {
			throw new IllegalStateException("expected one loaded block, found " + loaded.length);
		}
		boolean first = true;
		for (String[] r : rows) {
			Address at = addr(Long.parseUnsignedLong(r[1].substring(2), 16));
			long length = Long.parseLong(r[2]);
			MemoryBlock b;
			if (r[4].equals("-")) {
				b = mem.createUninitializedBlock(r[0], at, length, false);
			}
			else if (first) {
				b = loaded[0];
				if (!b.getStart().equals(at) || b.getSize() != length) {
					throw new IllegalStateException("the import placed " + b.getStart() + " where " + r[0] + " goes at " + at);
				}
				b.setName(r[0]);
				first = false;
			}
			else {
				byte[] bytes = Files.readAllBytes(dir.resolve(r[4]));
				b = mem.createInitializedBlock(r[0], at, new ByteArrayInputStream(bytes), length, monitor, false);
			}
			b.setRead(r[3].contains("r"));
			b.setWrite(r[3].contains("w"));
			b.setExecute(r[3].contains("x"));
		}
	}

	// Data first, then labels, then functions, so a function's disassembly sees the finished tables.
	int[] labels() throws Exception {
		List<String[]> rows = rows("labels.tsv");
		int labels = 0, data = 0, functions = 0;
		for (String[] r : rows) {
			Address at = addr(Long.parseUnsignedLong(r[0].substring(2), 16));
			if (r[1].equals("string")) {
				createAsciiString(at);
				data++;
				continue;
			}
			DataType type = dataType(r[1], Integer.parseInt(r[2]));
			if (type == null) {
				continue;
			}
			clearListing(at, at.add(type.getLength() - 1));
			createData(at, type);
			data++;
		}
		for (String[] r : rows) {
			if (r[1].equals("function")) {
				continue;
			}
			Address at = addr(Long.parseUnsignedLong(r[0].substring(2), 16));
			createLabel(at, r[3], true, SourceType.IMPORTED);
			if (r.length > 4 && !r[4].isEmpty()) {
				setPlateComment(at, r[4]);
			}
			labels++;
		}
		for (String[] r : rows) {
			if (!r[1].equals("function")) {
				continue;
			}
			Address at = addr(Long.parseUnsignedLong(r[0].substring(2), 16));
			new DisassembleCommand(at, null, true).applyTo(currentProgram, monitor);
			Function f = getFunctionAt(at);
			if (f == null) {
				new CreateFunctionCmd(at).applyTo(currentProgram, monitor);
				f = getFunctionAt(at);
			}
			if (f == null) {
				println("SgiPromImport: no function at " + at + " for " + r[3]);
				continue;
			}
			// A second name for the same entry (commands sharing a handler) is a label beside the first.
			if (f.getSymbol().getSource() == SourceType.DEFAULT) {
				f.setName(r[3], SourceType.IMPORTED);
				if (r.length > 4 && !r[4].isEmpty()) {
					setPlateComment(at, r[4]);
				}
			}
			else {
				createLabel(at, r[3], false, SourceType.IMPORTED);
			}
			functions++;
		}
		return new int[] { labels, data, functions };
	}

	DataType dataType(String kind, int size) {
		switch (kind) {
			case "ptr":
				return new PointerDataType(null, size);
			case "u8":
				return ByteDataType.dataType;
			case "u16":
				return WordDataType.dataType;
			case "u32":
				return DWordDataType.dataType;
			case "u64":
				return QWordDataType.dataType;
			case "chars":
				return new ArrayDataType(CharDataType.dataType, size, 1);
			default:
				return null;
		}
	}

	List<String[]> rows(String name) throws Exception {
		List<String[]> out = new ArrayList<>();
		for (String line : Files.readAllLines(dir.resolve(name))) {
			if (!line.isEmpty()) {
				out.add(line.split("\t", -1));
			}
		}
		return out;
	}

	Address addr(long a) {
		return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(a);
	}
}
