using Microsoft.Win32;
using System;
using System.Drawing;
using System.Windows.Forms;

namespace ProxiFyreUI.Infrastructure
{
    /// <summary>
    /// The appearance the user asked for. System follows the Windows light/dark apps setting;
    /// Light and Dark force a palette.
    /// </summary>
    public enum UiThemeMode
    {
        System = 0,
        Light = 1,
        Dark = 2
    }

    /// <summary>
    /// A resolved light or dark palette plus the logic that paints WinForms controls with it.
    /// The light palette is the stock WinForms appearance, so applying it restores the default
    /// look after a dark session.
    /// </summary>
    public sealed class UiTheme
    {
        /// <summary>
        /// The mode the running UI currently uses. MainForm keeps this in sync with its
        /// settings so short-lived child dialogs (rule editor, process picker, input dialogs)
        /// resolve the same theme without taking a settings dependency.
        /// </summary>
        public static UiThemeMode CurrentMode { get; set; } = UiThemeMode.System;

        public static UiTheme Light { get; } = new UiTheme(false);

        public static UiTheme Dark { get; } = new UiTheme(true);

        public bool IsDark { get; }

        /// <summary>Form, tab page, panel, and group box background.</summary>
        public Color Background { get; }

        /// <summary>Text box, list box, combo box, and grid background.</summary>
        public Color Surface { get; }

        public Color Text { get; }

        public Color SubtleText { get; }

        public Color ButtonBackground { get; }

        public Color GridLine { get; }

        public Color Selection { get; }

        public Color SelectionText { get; }

        public Color Success { get; }

        public Color Error { get; }

        public Color Warning { get; }

        /// <summary>Background for grid rows that carry validation warnings.</summary>
        public Color WarningBackground { get; }

        private UiTheme(bool isDark)
        {
            IsDark = isDark;
            if (isDark)
            {
                Background = Color.FromArgb(32, 32, 32);
                Surface = Color.FromArgb(43, 43, 43);
                Text = Color.FromArgb(240, 240, 240);
                SubtleText = Color.FromArgb(170, 170, 170);
                ButtonBackground = Color.FromArgb(58, 58, 58);
                GridLine = Color.FromArgb(64, 64, 64);
                Selection = Color.FromArgb(0, 120, 215);
                SelectionText = Color.White;
                Success = Color.FromArgb(120, 200, 120);
                Error = Color.FromArgb(230, 120, 120);
                Warning = Color.FromArgb(220, 180, 90);
                WarningBackground = Color.FromArgb(70, 62, 38);
            }
            else
            {
                Background = SystemColors.Control;
                Surface = SystemColors.Window;
                Text = SystemColors.ControlText;
                SubtleText = SystemColors.GrayText;
                ButtonBackground = SystemColors.Control;
                GridLine = SystemColors.ControlDark;
                Selection = SystemColors.Highlight;
                SelectionText = SystemColors.HighlightText;
                Success = Color.DarkGreen;
                Error = Color.DarkRed;
                Warning = Color.DarkGoldenrod;
                WarningBackground = Color.FromArgb(255, 249, 222);
            }
        }

        /// <summary>
        /// Resolves a requested mode to a concrete palette. System reads the current Windows
        /// personalization on every call so live system theme changes are picked up.
        /// </summary>
        public static UiTheme Resolve(UiThemeMode mode)
        {
            switch (mode)
            {
                case UiThemeMode.Dark:
                    return Dark;
                case UiThemeMode.Light:
                    return Light;
                default:
                    return GetSystemUsesDarkTheme() ? Dark : Light;
            }
        }

        /// <summary>
        /// Reads the Windows "Let apps use light or dark mode" personalization
        /// (AppsUseLightTheme; 0 means dark). Falls back to light when the value is missing or
        /// unreadable (older Windows builds, locked-down accounts).
        /// </summary>
        public static bool GetSystemUsesDarkTheme()
        {
            try
            {
                using (var key = Registry.CurrentUser.OpenSubKey(
                    @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"))
                {
                    var value = key?.GetValue("AppsUseLightTheme");
                    return value is int intValue && intValue == 0;
                }
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Paints <paramref name="root"/> and every control it contains with this theme.
        /// Controls that carry deliberate colors (hint labels, warnings) must re-apply those
        /// afterwards from the palette.
        /// </summary>
        public void ApplyTo(Control root)
        {
            if (root == null)
                return;

            ApplyToControl(root);
            foreach (Control child in root.Controls)
                ApplyToControl(child);
        }

        private void ApplyToControl(Control control)
        {
            if (IsDark)
            {
                switch (control)
                {
                    case Form form:
                        form.BackColor = Background;
                        form.ForeColor = Text;
                        break;
                    case DataGridView grid:
                        grid.BackgroundColor = Surface;
                        grid.GridColor = GridLine;
                        grid.DefaultCellStyle.BackColor = Surface;
                        grid.DefaultCellStyle.ForeColor = Text;
                        grid.DefaultCellStyle.SelectionBackColor = Selection;
                        grid.DefaultCellStyle.SelectionForeColor = SelectionText;
                        grid.EnableHeadersVisualStyles = false;
                        var headerStyle = new DataGridViewCellStyle
                        {
                            BackColor = Background,
                            ForeColor = Text,
                            SelectionBackColor = Selection,
                            SelectionForeColor = SelectionText
                        };
                        grid.ColumnHeadersDefaultCellStyle = headerStyle;
                        grid.RowHeadersDefaultCellStyle = headerStyle;
                        break;
                    case ComboBox comboBox:
                        comboBox.BackColor = Surface;
                        comboBox.ForeColor = Text;
                        break;
                    case RichTextBox richTextBox:
                        richTextBox.BackColor = Surface;
                        richTextBox.ForeColor = Text;
                        break;
                    case TextBox textBox:
                        textBox.BackColor = Surface;
                        textBox.ForeColor = Text;
                        break;
                    case ListBox listBox:
                        listBox.BackColor = Surface;
                        listBox.ForeColor = Text;
                        break;
                    case GroupBox groupBox:
                        groupBox.BackColor = Background;
                        groupBox.ForeColor = Text;
                        break;
                    case Button button:
                        button.UseVisualStyleBackColor = false;
                        button.BackColor = ButtonBackground;
                        button.ForeColor = Text;
                        break;
                    case Label label:
                        label.ForeColor = Text;
                        break;
                    case CheckBox checkBox:
                        checkBox.ForeColor = Text;
                        break;
                    case TabControl tabControl:
                        tabControl.BackColor = Background;
                        break;
                    case TabPage tabPage:
                        tabPage.BackColor = Background;
                        tabPage.ForeColor = Text;
                        break;
                    case StatusStrip statusStrip:
                        statusStrip.BackColor = Background;
                        statusStrip.ForeColor = Text;
                        break;
                    case ToolStrip toolStrip:
                        toolStrip.BackColor = Background;
                        toolStrip.ForeColor = Text;
                        break;
                    case Panel panel:
                        panel.BackColor = Background;
                        break;
                    case ProgressBar progressBar:
                        progressBar.BackColor = Surface;
                        break;
                }
            }
            else
            {
                // Restore the stock appearance; Color.Empty means "use the control default".
                switch (control)
                {
                    case Form form:
                        form.BackColor = Color.Empty;
                        form.ForeColor = Color.Empty;
                        break;
                    case DataGridView grid:
                        grid.BackgroundColor = Color.Empty;
                        grid.GridColor = Color.Empty;
                        grid.DefaultCellStyle = new DataGridViewCellStyle();
                        grid.ColumnHeadersDefaultCellStyle = new DataGridViewCellStyle();
                        grid.RowHeadersDefaultCellStyle = new DataGridViewCellStyle();
                        grid.EnableHeadersVisualStyles = true;
                        break;
                    case ComboBox comboBox:
                        comboBox.BackColor = Color.Empty;
                        comboBox.ForeColor = Color.Empty;
                        break;
                    case RichTextBox richTextBox:
                        richTextBox.BackColor = Color.Empty;
                        richTextBox.ForeColor = Color.Empty;
                        break;
                    case TextBox textBox:
                        textBox.BackColor = Color.Empty;
                        textBox.ForeColor = Color.Empty;
                        break;
                    case ListBox listBox:
                        listBox.BackColor = Color.Empty;
                        listBox.ForeColor = Color.Empty;
                        break;
                    case GroupBox groupBox:
                        groupBox.BackColor = Color.Empty;
                        groupBox.ForeColor = Color.Empty;
                        break;
                    case Button button:
                        button.UseVisualStyleBackColor = true;
                        button.BackColor = Color.Empty;
                        button.ForeColor = Color.Empty;
                        break;
                    case Label label:
                        label.ForeColor = Color.Empty;
                        break;
                    case CheckBox checkBox:
                        checkBox.ForeColor = Color.Empty;
                        break;
                    case TabControl tabControl:
                        tabControl.BackColor = Color.Empty;
                        break;
                    case TabPage tabPage:
                        tabPage.BackColor = Color.Empty;
                        tabPage.ForeColor = Color.Empty;
                        break;
                    case StatusStrip statusStrip:
                        statusStrip.BackColor = Color.Empty;
                        statusStrip.ForeColor = Color.Empty;
                        break;
                    case ToolStrip toolStrip:
                        toolStrip.BackColor = Color.Empty;
                        toolStrip.ForeColor = Color.Empty;
                        break;
                    case Panel panel:
                        panel.BackColor = Color.Empty;
                        break;
                    case ProgressBar progressBar:
                        progressBar.BackColor = Color.Empty;
                        break;
                }
            }
        }
    }
}
