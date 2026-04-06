using System.Runtime.Versioning;

[SupportedOSPlatform("windows")]
internal static class Program
{
    public static int Main(string[] args)
    {
        if (!OperatingSystem.IsWindows())
        {
            Console.Error.WriteLine("[X] This tool only runs on Windows.");
            return 1;
        }

        ArgumentParseResult parseResult = AuditOptions.Parse(args);
        if (!parseResult.Success)
        {
            Console.Error.WriteLine($"[X] {parseResult.ErrorMessage}");
            Console.Error.WriteLine();
            AuditOptions.PrintUsage();
            return 1;
        }

        if (parseResult.ShowHelp || parseResult.Options is null)
        {
            AuditOptions.PrintUsage();
            return 0;
        }

        try
        {
            var scanner = new WindowsAuditScanner(parseResult.Options);
            AuditReport report = scanner.Run();

            ReportWriter.Write(report, parseResult.Options);
            AuditUploadClient.UploadIfConfigured(report, parseResult.Options);
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[X] Fatal error: {ex.Message}");
            return 1;
        }
    }
}
