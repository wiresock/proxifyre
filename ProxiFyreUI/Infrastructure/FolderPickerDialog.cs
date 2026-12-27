using System;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace ProxiFyreUI.Infrastructure
{
    /// <summary>
    /// Picks a folder with the Windows Vista and later common item dialog, the one that
    /// <see cref="OpenFileDialog"/> shows for files. <see cref="FolderBrowserDialog"/> on
    /// .NET Framework only offers the old folder tree.
    /// </summary>
    internal sealed class FolderPickerDialog : CommonDialog
    {
        internal const uint OptionPickFolders = 0x20;
        internal const uint OptionForceFileSystem = 0x40;
        private const uint DisplayNameFileSystemPath = 0x80058000;
        // HRESULT_FROM_WIN32(ERROR_CANCELLED)
        private const int Cancelled = unchecked((int)0x800704C7);

        /// <summary>The title of the dialog window.</summary>
        internal string Title { get; set; }

        /// <summary>The full path of the chosen folder, or null when none was chosen.</summary>
        internal string SelectedPath { get; private set; }

        public override void Reset()
        {
            Title = null;
            SelectedPath = null;
        }

        protected override bool RunDialog(IntPtr hwndOwner)
        {
            SelectedPath = null;
            var dialog = CreateNativeDialog(Title);
            try
            {
                var result = dialog.Show(hwndOwner);
                if (result == Cancelled)
                    return false;
                Marshal.ThrowExceptionForHR(result);

                SelectedPath = GetFileSystemPath(dialog.GetResult());
                return true;
            }
            finally
            {
                Marshal.FinalReleaseComObject(dialog);
            }
        }

        internal static IFileOpenDialog CreateNativeDialog(string title)
        {
            var dialog = (IFileOpenDialog)new FileOpenDialog();
            // Without ForceFileSystem a library, which has no path of its own, could be chosen.
            dialog.SetOptions(dialog.GetOptions() | OptionPickFolders | OptionForceFileSystem);
            if (!string.IsNullOrEmpty(title))
                dialog.SetTitle(title);
            return dialog;
        }

        internal static string GetFileSystemPath(IShellItem item) =>
            item.GetDisplayName(DisplayNameFileSystemPath);

        [ComImport, Guid("DC1C5A9C-E88A-4DDE-A5A1-60F82A20AEF7"),
         ClassInterface(ClassInterfaceType.None)]
        private class FileOpenDialog
        {
        }

        // In the two interfaces below, each _VtblGap stands for the methods declared between the
        // ones that are used.
        [ComImport, Guid("D57C7288-D4AD-4768-BE02-9D969532D960"),
         InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        internal interface IFileOpenDialog
        {
            [PreserveSig]
            int Show(IntPtr owner);
            void _VtblGap1_5();
            void SetOptions(uint options);
            uint GetOptions();
            void _VtblGap2_6();
            void SetTitle([MarshalAs(UnmanagedType.LPWStr)] string title);
            void _VtblGap3_2();
            IShellItem GetResult();
        }

        [ComImport, Guid("43826D1E-E718-42EE-BC55-A1E261C37BFE"),
         InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        internal interface IShellItem
        {
            void _VtblGap0_2();
            [return: MarshalAs(UnmanagedType.LPWStr)]
            string GetDisplayName(uint displayNameType);
        }
    }
}
