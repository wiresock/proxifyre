#requires -Version 5.1

[CmdletBinding()]
param(
    [string]$UiDirectory = (Join-Path $PSScriptRoot '..\bin\exe\x64\Release'),
    [string]$ManifestPath = (Join-Path $PSScriptRoot '..\ProxiFyreUI\app.manifest'),
    [ValidateRange(100, 500)]
    [int]$ExpectedScale = 150
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($PSVersionTable.PSEdition -ne 'Desktop') {
    throw 'Run this test in Windows PowerShell 5.1 on the display you want to test.'
}

$uiPath = (Resolve-Path -LiteralPath $UiDirectory).ProviderPath
$manifestSource = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $ManifestPath).ProviderPath)

# Use a fresh process so the launcher's manifest sets DPI awareness before WinForms initializes.
# The harness only constructs the dialog; it does not start the UI or touch the service.
$manifestSource = $manifestSource.Replace('@@PROXIFYRE_VERSION@@', '1.0.0').Replace('requireAdministrator', 'asInvoker')
$source = @'
using System;
using System.Drawing;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Windows.Forms;

internal static class WarningDialogProbe
{
    [DllImport("user32.dll")]
    private static extern uint GetDpiForWindow(IntPtr window);

    [DllImport("user32.dll")]
    private static extern IntPtr GetWindowDpiAwarenessContext(IntPtr window);

    [DllImport("user32.dll")]
    private static extern bool AreDpiAwarenessContextsEqual(IntPtr first, IntPtr second);

    [DllImport("user32.dll")]
    private static extern IntPtr MonitorFromWindow(IntPtr window, uint flags);

    [DllImport("shcore.dll")]
    private static extern int GetScaleFactorForMonitor(IntPtr monitor, out int scale);

    [STAThread]
    private static int Main(string[] args)
    {
        var ui = Assembly.LoadFrom(args[0]);
        var fontBootstrap = ui.GetType("ProxiFyreUI.Infrastructure.WinFormsFontBootstrap", true);

        Application.SetCompatibleTextRenderingDefault(false);
        fontBootstrap.GetMethod("EnsureDefaultFont", BindingFlags.Static | BindingFlags.NonPublic,
            null, Type.EmptyTypes, null).Invoke(null, null);
        Application.EnableVisualStyles();

        var dialogType = ui.GetType("ProxiFyreUI.Infrastructure.DarkMessageBoxForm", true);
        const string warning = "Warning: DNS queries addressed to IPv6 servers are blocked because the " +
            "server override is IPv4. Name resolution then relies on Windows querying a DNS server of " +
            "the override's address family. (dns.serverOverride)";
        const string prompt = "\r\n\r\nSave despite these warnings?";
        int expectedScale = int.Parse(args[1]);
        int compact = CheckDialog(dialogType, warning + prompt, expectedScale, requireScroll: false);
        if (compact > 1)
            return compact;

        string longWarning = string.Join("\r\n\r\n", Enumerable.Repeat(warning, 40)) + prompt;
        int scrollable = CheckDialog(dialogType, longWarning, expectedScale, requireScroll: true);
        return Math.Max(compact, scrollable);
    }

    private static int CheckDialog(Type dialogType, string text, int expectedScale, bool requireScroll)
    {
        using (var dialog = (Form)Activator.CreateInstance(dialogType, text, "Configuration warnings",
            MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2,
            null, (MessageBoxOptions)0))
        {
            IntPtr window = dialog.Handle;
            int scale;
            if (GetScaleFactorForMonitor(MonitorFromWindow(window, 2), out scale) != 0 ||
                scale != expectedScale)
            {
                Console.Error.WriteLine("Expected the dialog on a {0}% display; found {1}%.", expectedScale, scale);
                return 2;
            }

            uint dpi = GetDpiForWindow(window);
            if (!AreDpiAwarenessContextsEqual(GetWindowDpiAwarenessContext(window), new IntPtr(-4)) ||
                dpi != Math.Round(scale * 96.0 / 100))
            {
                Console.Error.WriteLine("Expected a Per-Monitor V2 dialog at {0}%; got {1} DPI.",
                    scale, dpi);
                return 3;
            }

            // Run the load-time layout without showing the dialog or playing the warning sound.
            dialog.PerformLayout();
            dialogType.GetMethod("OnLoad", BindingFlags.Instance | BindingFlags.NonPublic |
                BindingFlags.DeclaredOnly).Invoke(dialog, new object[] { EventArgs.Empty });

            var scrollPanel = dialog.Controls.OfType<Panel>().SingleOrDefault(panel => panel.AutoScroll);
            var label = (scrollPanel == null ? dialog.Controls : scrollPanel.Controls).OfType<Label>().Single();
            Control messageArea = scrollPanel == null ? (Control)label : scrollPanel;
            var needed = TextRenderer.MeasureText(label.Text, label.Font, new Size(label.Width, int.MaxValue),
                TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl | TextFormatFlags.NoPrefix);
            bool messageFits = (!requireScroll || scrollPanel != null) &&
                dialog.ClientRectangle.Contains(messageArea.Bounds) &&
                needed.Height <= label.Height &&
                (scrollPanel == null || label.Right <= scrollPanel.ClientSize.Width);

            var buttons = dialog.Controls.OfType<Button>().OrderBy(button => button.Left).ToArray();
            bool buttonsFit = buttons.Length == 2 && buttons[0].DialogResult == DialogResult.Yes &&
                buttons[1].DialogResult == DialogResult.No && buttons[0].Right <= buttons[1].Left &&
                buttons.All(button => dialog.ClientRectangle.Contains(button.Bounds) &&
                    button.Top >= messageArea.Bottom && button.Enabled && button.TabStop);

            Console.WriteLine("Display: {0}%; window DPI: {1}; client: {2}; message area: {3}",
                scale, dpi, dialog.ClientRectangle, messageArea.Bounds);
            Console.WriteLine("Scrollable: {0}; warning fits: {1}; Yes/No fit and are reachable: {2}",
                scrollPanel != null, messageFits, buttonsFit);
            return messageFits && buttonsFit ? 0 : 1;
        }
    }
}
'@

$scratch = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) (
    'proxifyre-warning-dpi-' + [guid]::NewGuid().ToString('N'))))
try {
    $manifest = Join-Path $scratch.FullName 'probe.manifest'
    $exe = Join-Path $scratch.FullName 'probe.exe'
    Set-Content -LiteralPath $manifest -Value $manifestSource -Encoding UTF8
    Copy-Item -LiteralPath (Join-Path $uiPath 'ProxiFyreUI.exe.config') -Destination "$exe.config"

    $references = [string[]]@('System.dll', 'System.Core.dll', 'System.Drawing.dll', 'System.Windows.Forms.dll')
    $options = [CodeDom.Compiler.CompilerParameters]::new($references, $exe)
    $options.GenerateExecutable = $true
    $options.CompilerOptions = "/win32manifest:`"$manifest`""
    $compiler = [Microsoft.CSharp.CSharpCodeProvider]::new()
    try {
        $build = $compiler.CompileAssemblyFromSource($options, $source)
        if ($build.Errors.HasErrors) {
            throw ($build.Errors | Out-String)
        }
    }
    finally {
        $compiler.Dispose()
    }

    & $exe (Join-Path $uiPath 'ProxiFyreUI.Managed.dll') $ExpectedScale
    if ($LASTEXITCODE -eq 2) {
        throw 'The dialog was not on the expected display scale.'
    }
    if ($LASTEXITCODE -eq 3) {
        throw 'The dialog did not use the DPI awareness declared by the launcher manifest.'
    }
    if ($LASTEXITCODE -ne 0) {
        throw 'The configuration warning or its buttons are clipped at this display scale.'
    }
}
finally {
    Get-ChildItem -LiteralPath $scratch.FullName -File | Remove-Item
    Remove-Item -LiteralPath $scratch.FullName
}
