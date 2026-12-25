// Parses every .kql file with Microsoft's own Kusto parser. Checks syntax, not table schemas or results.
using System;
using System.IO;
using System.Linq;
using Kusto.Language;
using Kusto.Language.Editor;

int bad = 0, n = 0;
foreach (var f in Directory.GetFiles(args[0], "*.kql").OrderBy(x => x))
{
    // The 03/04 files hold many queries, each under a "// --- X1." header.
    var blocks = System.Text.RegularExpressions.Regex.Split(File.ReadAllText(f), @"(?m)^(?=// --- [A-Z]\d+\.)");
    foreach (var q in blocks)
    {
        if (q.Split('\n').All(l => l.Trim() == "" || l.TrimStart().StartsWith("//"))) continue;
        n++;
        var title = q.TrimStart().Split('\n')[0];
        foreach (var d in KustoCode.Parse(q).GetSyntaxDiagnostics())
        {
            bad++;
            Console.WriteLine($"{Path.GetFileName(f)} [{title}] offset {d.Start}: {d.Message}");
        }
    }
}
Console.WriteLine($"KQL: {n} queries parsed, {bad} syntax errors");
return bad == 0 && n > 0 ? 0 : 1;
