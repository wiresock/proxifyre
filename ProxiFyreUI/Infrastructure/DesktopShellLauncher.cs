using System;
using System.Runtime.InteropServices;

namespace ProxiFyreUI.Infrastructure
{
    /// <summary>
    /// Opens a web page through the desktop's own Explorer process. The GUI is always elevated,
    /// and Process.Start would hand its administrator token to the browser. Explorer starts the
    /// browser with the rights and the profile of the user signed in to the desktop instead.
    /// </summary>
    internal static class DesktopShellLauncher
    {
        private const int CsidlDesktop = 0;
        private const int SwcDesktop = 8;
        private const int SwfoNeedDispatch = 1;
        private const int SwShowNormal = 1;
        private const uint SvgioBackground = 0;
        private const int AsfwAny = -1;

        private static readonly Guid SidTopLevelBrowser =
            new Guid("4C96BE40-915C-11CF-99D3-00AA004AE837");
        private static readonly Guid IidDispatch =
            new Guid("00020400-0000-0000-C000-000000000046");

        /// <summary>
        /// Opens the address, or throws when there is no usable desktop shell. There is no
        /// fallback to an elevated browser.
        /// </summary>
        internal static void OpenWebPage(string url)
        {
            Uri uri;
            if (!Uri.TryCreate(url, UriKind.Absolute, out uri) || uri.Scheme != Uri.UriSchemeHttps)
                throw new ArgumentException("Only https addresses can be opened.", nameof(url));

            object desktop = CsidlDesktop;
            object root = null;
            int windowHandle;
            var windows = (IShellWindows)new ShellWindows();
            var serviceProvider = windows.FindWindowSW(ref desktop, ref root, SwcDesktop,
                out windowHandle, SwfoNeedDispatch) as IServiceProvider;
            if (serviceProvider == null)
                throw new InvalidOperationException("The Windows desktop shell is not running.");

            var service = SidTopLevelBrowser;
            var browserId = typeof(IShellBrowser).GUID;
            var browser = (IShellBrowser)serviceProvider.QueryService(ref service, ref browserId);
            var dispatchId = IidDispatch;
            var folderView = (IShellFolderViewDual)browser.QueryActiveShellView()
                .GetItemObject(SvgioBackground, ref dispatchId);
            var shell = (IShellDispatch2)folderView.Application;

            // The browser is started by another process, which may not take the foreground from
            // this one without permission. Failure only means the browser opens in the background.
            AllowSetForegroundWindow(AsfwAny);
            shell.ShellExecute(uri.AbsoluteUri, string.Empty, string.Empty, "open", SwShowNormal);
        }

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool AllowSetForegroundWindow(int processId);

        [ComImport, Guid("9BA05972-F6A8-11CF-A442-00A0C90A8F39"),
         ClassInterface(ClassInterfaceType.None)]
        private class ShellWindows
        {
        }

        [ComImport, Guid("85CB6900-4D95-11CF-960C-0080C7F4EE85"),
         InterfaceType(ComInterfaceType.InterfaceIsIDispatch)]
        private interface IShellWindows
        {
            [return: MarshalAs(UnmanagedType.IDispatch)]
            object FindWindowSW([MarshalAs(UnmanagedType.Struct)] ref object location,
                [MarshalAs(UnmanagedType.Struct)] ref object locationRoot, int windowClass,
                out int windowHandle, int options);
        }

        [ComImport, Guid("6D5140C1-7436-11CE-8034-00AA006009FA"),
         InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IServiceProvider
        {
            [return: MarshalAs(UnmanagedType.Interface)]
            object QueryService(ref Guid service, ref Guid interfaceId);
        }

        // In the two interfaces below, _VtblGap stands for the twelve methods declared before the
        // one that is used.
        [ComImport, Guid("000214E2-0000-0000-C000-000000000046"),
         InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IShellBrowser
        {
            void _VtblGap0_12();
            IShellView QueryActiveShellView();
        }

        [ComImport, Guid("000214E3-0000-0000-C000-000000000046"),
         InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IShellView
        {
            void _VtblGap0_12();
            [return: MarshalAs(UnmanagedType.IDispatch)]
            object GetItemObject(uint item, ref Guid interfaceId);
        }

        [ComImport, Guid("E7A1AF80-4D96-11CF-960C-0080C7F4EE85"),
         InterfaceType(ComInterfaceType.InterfaceIsIDispatch)]
        private interface IShellFolderViewDual
        {
            object Application { [return: MarshalAs(UnmanagedType.IDispatch)] get; }
        }

        [ComImport, Guid("A4C6892C-3BA9-11D2-9DEA-00C04FB16162"),
         InterfaceType(ComInterfaceType.InterfaceIsIDispatch)]
        private interface IShellDispatch2
        {
            void ShellExecute([MarshalAs(UnmanagedType.BStr)] string file,
                [MarshalAs(UnmanagedType.Struct)] object arguments,
                [MarshalAs(UnmanagedType.Struct)] object directory,
                [MarshalAs(UnmanagedType.Struct)] object operation,
                [MarshalAs(UnmanagedType.Struct)] object show);
        }
    }
}
