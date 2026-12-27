using NUnit.Framework;
using ProxiFyreUI.Infrastructure;
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;

namespace ProxiFyre.Tests
{
    [TestFixture]
    [Apartment(ApartmentState.STA)]
    public sealed class FolderPickerDialogTests
    {
        [Test]
        public void NativeDialogPicksFileSystemFolders()
        {
            var dialog = FolderPickerDialog.CreateNativeDialog("Select a folder");
            try
            {
                const uint pathMustExist = 0x800;
                var options = dialog.GetOptions();
                Assert.Multiple(() =>
                {
                    Assert.That(options & FolderPickerDialog.OptionPickFolders, Is.Not.Zero);
                    Assert.That(options & FolderPickerDialog.OptionForceFileSystem, Is.Not.Zero);
                    Assert.That(options & pathMustExist, Is.Not.Zero, "the defaults are kept");
                });
            }
            finally
            {
                Marshal.FinalReleaseComObject(dialog);
            }
        }

        [Test]
        public void ChosenItemGivesItsFullPath()
        {
            var folder = Environment.GetFolderPath(Environment.SpecialFolder.System);
            var drive = Path.GetPathRoot(folder);

            Assert.That(PathOfShellItem(folder), Is.EqualTo(folder).IgnoreCase);
            Assert.That(PathOfShellItem(drive), Is.EqualTo(drive).IgnoreCase);
        }

        private static string PathOfShellItem(string path)
        {
            var interfaceId = typeof(FolderPickerDialog.IShellItem).GUID;
            var item = SHCreateItemFromParsingName(path, IntPtr.Zero, ref interfaceId);
            try
            {
                return FolderPickerDialog.GetFileSystemPath(item);
            }
            finally
            {
                Marshal.FinalReleaseComObject(item);
            }
        }

        [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, PreserveSig = false)]
        private static extern FolderPickerDialog.IShellItem SHCreateItemFromParsingName(
            string path, IntPtr bindContext, ref Guid interfaceId);
    }
}
