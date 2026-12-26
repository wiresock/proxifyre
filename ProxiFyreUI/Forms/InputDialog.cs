using ProxiFyre.Configuration;
using ProxiFyreUI.Infrastructure;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows.Forms;

namespace ProxiFyreUI.Forms
{
    internal partial class InputDialog : Form
    {
        private readonly Func<string, string> _findError;

        /// <param name="findError">
        /// Checks the value when OK is chosen and returns why it cannot be used, or null. The
        /// reason is shown and the dialog stays open, so that what was typed is not lost.
        /// </param>
        public InputDialog(string title, string prompt, string initialValue = "",
            Func<string, string> findError = null)
        {
            _findError = findError;
            InitializeComponent();
            UiTheme.Current.ApplyTo(this);
            Text = title;
            promptLabel.Text = prompt;
            valueTextBox.Text = initialValue ?? string.Empty;
            valueTextBox.SelectAll();
            ShowValueError = error => DarkMessageBox.Show(this, error, Text,
                MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        public string Value => valueTextBox.Text;

        /// <summary>Shows why a value was refused. Replaced in tests, which cannot answer a message box.</summary>
        internal Action<string> ShowValueError { get; set; }

        /// <summary>
        /// True when <paramref name="value"/> means the same as an entry of the list other than
        /// the edited one. An entry left as it was is never refused, also when the configuration
        /// file already repeats it.
        /// </summary>
        internal static bool RepeatsAnotherEntry(IReadOnlyList<string> entries, int editedIndex, string value)
        {
            if (string.Equals(entries[editedIndex], value, StringComparison.Ordinal))
                return false;

            // As when an entry is added: "C:/Tools/" duplicates "C:\Tools\", and "C:\Games\**\**" is "C:\Games\**".
            var canonical = ApplicationMatchPattern.CanonicalizePattern(value);
            return entries.Where((entry, index) => index != editedIndex).Any(entry => string.Equals(
                ApplicationMatchPattern.CanonicalizePattern(entry), canonical, StringComparison.OrdinalIgnoreCase));
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            var error = DialogResult == DialogResult.OK ? _findError?.Invoke(Value) : null;
            if (error != null)
            {
                e.Cancel = true;
                ShowValueError(error);
                valueTextBox.Focus();
            }
            base.OnFormClosing(e);
        }

        private void ValueTextBox_TextChanged(object sender, EventArgs e)
        {
            okButton.Enabled = !string.IsNullOrWhiteSpace(valueTextBox.Text);
        }
    }
}
