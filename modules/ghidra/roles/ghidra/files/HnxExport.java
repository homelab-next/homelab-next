// SPDX-License-Identifier: Apache-2.0
// Ghidra post-script of the ghidra module: after the headless analysis it writes the program's
// facts as JSON for the read-only results server. It only reads the analysed program's database
// (Ghidra parses the file, it never executes it) and writes under the output directory it is given.
// Arguments: <output dir> <max decompiled functions> <seconds per decompile> <max strings>
// Output: meta.json, functions.jsonl, imports.jsonl, strings.jsonl, decompiled/<entry>.c
// @category HnxSelfAudit

import java.io.BufferedWriter;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.ExternalLocationIterator;
import ghidra.program.util.DefinedStringIterator;

public class HnxExport extends GhidraScript {
    private static final int MAX_NAME = 300;
    private static final int MAX_STRING = 4096;
    private static final int MAX_C = 400000;

    private static String q(String s) {
        if (s == null) {
            return "null";
        }
        StringBuilder b = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < 0x20 || c == 0x7f) {
                        b.append(String.format("\\u%04x", (int) c));
                    } else {
                        b.append(c);
                    }
            }
        }
        return b.append('"').toString();
    }

    private static String cut(String s, int max) {
        return s != null && s.length() > max ? s.substring(0, max) : s;
    }

    private BufferedWriter open(File dir, String name) throws IOException {
        return Files.newBufferedWriter(new File(dir, name).toPath(), StandardCharsets.UTF_8);
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 4) {
            throw new IllegalArgumentException("usage: <output dir> <max decompiled> <seconds> <max strings>");
        }
        File out = new File(args[0]);
        int maxDecompile = Integer.parseInt(args[1]);
        int decompileSeconds = Integer.parseInt(args[2]);
        int maxStrings = Integer.parseInt(args[3]);
        File decompiledDir = new File(out, "decompiled");
        Files.createDirectories(decompiledDir.toPath());

        long functions = 0, decompiled = 0, imports = 0, strings = 0;
        boolean stringsCut = false, decompileCut = false;

        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        try (BufferedWriter fw = open(out, "functions.jsonl")) {
            FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
            while (it.hasNext() && !monitor.isCancelled()) {
                Function f = it.next();
                String entry = f.getEntryPoint().toString();
                boolean text = false;
                if (!f.isThunk() && !f.isExternal()) {
                    if (decompiled < maxDecompile) {
                        DecompileResults r = decomp.decompileFunction(f, decompileSeconds, monitor);
                        if (r != null && r.decompileCompleted() && r.getDecompiledFunction() != null) {
                            String c = cut(r.getDecompiledFunction().getC(), MAX_C);
                            Files.write(new File(decompiledDir, entry.toLowerCase() + ".c").toPath(),
                                c.getBytes(StandardCharsets.UTF_8));
                            text = true;
                            decompiled++;
                        }
                    } else {
                        decompileCut = true;
                    }
                }
                fw.write("{\"name\":" + q(cut(f.getName(), MAX_NAME)) + ",\"entry\":" + q(entry)
                    + ",\"size\":" + f.getBody().getNumAddresses() + ",\"thunk\":" + f.isThunk()
                    + ",\"external\":" + f.isExternal() + ",\"decompiled\":" + text + "}\n");
                functions++;
            }
        } finally {
            decomp.dispose();
        }

        try (BufferedWriter iw = open(out, "imports.jsonl")) {
            for (String lib : currentProgram.getExternalManager().getExternalLibraryNames()) {
                ExternalLocationIterator xs = currentProgram.getExternalManager().getExternalLocations(lib);
                while (xs.hasNext()) {
                    ExternalLocation x = xs.next();
                    String name = x.getOriginalImportedName() != null ? x.getOriginalImportedName() : x.getLabel();
                    iw.write("{\"library\":" + q(cut(lib, MAX_NAME)) + ",\"name\":" + q(cut(name, MAX_NAME)) + "}\n");
                    imports++;
                }
            }
        }

        try (BufferedWriter sw = open(out, "strings.jsonl")) {
            for (Data d : DefinedStringIterator.forProgram(currentProgram)) {
                if (strings >= maxStrings) {
                    stringsCut = true;
                    break;
                }
                StringDataInstance si = StringDataInstance.getStringDataInstance(d);
                String v = si == null ? null : si.getStringValue();
                if (v == null) {
                    continue;
                }
                sw.write("{\"addr\":" + q(d.getAddress().toString()) + ",\"value\":" + q(cut(v, MAX_STRING)) + "}\n");
                strings++;
            }
        }

        try (BufferedWriter mw = open(out, "meta.json")) {
            mw.write("{\"format\":" + q(currentProgram.getExecutableFormat())
                + ",\"language_id\":" + q(currentProgram.getLanguageID().toString())
                + ",\"arch\":" + q(currentProgram.getLanguage().getProcessor().toString())
                + ",\"bits\":" + (currentProgram.getDefaultPointerSize() * 8)
                + ",\"endian\":" + q(currentProgram.getLanguage().isBigEndian() ? "big" : "little")
                + ",\"compiler\":" + q(currentProgram.getCompilerSpec().getCompilerSpecID().toString())
                + ",\"function_count\":" + functions + ",\"imports_count\":" + imports
                + ",\"strings_count\":" + strings + ",\"decompiled_count\":" + decompiled
                + ",\"strings_truncated\":" + stringsCut + ",\"decompile_truncated\":" + decompileCut + "}\n");
        }
    }
}
