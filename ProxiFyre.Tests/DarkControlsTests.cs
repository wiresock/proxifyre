using NUnit.Framework;
using ProxiFyreUI.Forms;
using ProxiFyreUI.Infrastructure;
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;

namespace ProxiFyre.Tests
{
    [TestFixture]
    [Apartment(ApartmentState.STA)]
    public sealed class DarkControlsTests
    {
        [Test]
        public void TextBoxStaysSingleLineSoPasswordMaskingWorks()
        {
            using (var textBox = new DarkTextBox())
            {
                // A multiline edit control ignores the password character and would show a
                // password in clear text.
                Assert.That(textBox.InnerTextBox.Multiline, Is.False);

                textBox.UseSystemPasswordChar = true;
                Assert.That(textBox.InnerTextBox.UseSystemPasswordChar, Is.True);
            }
        }

        [Test]
        public void MaskedTextIsNotExposedAsTheAccessibleNameOfTheWrappingPanel()
        {
            using (var textBox = new DarkTextBox())
            {
                textBox.UseSystemPasswordChar = true;
                textBox.Text = "hunter2";
                textBox.CreateControl();

                // The panel's Text is the inner box's content; it must not become the name
                // screen readers and UI Automation clients are given for the panel.
                Assert.That(textBox.AccessibilityObject.Name, Is.Not.EqualTo("hunter2"));
            }
        }

        private const int WmGetFont = 0x0031;

        [DllImport("user32.dll")]
        private static extern IntPtr SendMessage(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam);

        [Test]
        public void DarkTabHeadersAreSizedForTheFontTheirCaptionsAreDrawnIn()
        {
            using (var form = new Form())
            using (var font = new Font("Segoe UI", 9f))
            using (var tabControl = new DarkTabControl())
            {
                tabControl.Font = font;
                tabControl.TabPages.Add(new TabPage("Settings / Diagnostics"));
                form.Controls.Add(tabControl);
                UiTheme.Dark.ApplyTo(form);

                // WinForms does not send the font to a control that paints itself; without it
                // the native tab control reports no font and measures with the System font.
                var nativeFont = SendMessage(tabControl.Handle, WmGetFont, IntPtr.Zero, IntPtr.Zero);

                Assert.That(nativeFont, Is.Not.EqualTo(IntPtr.Zero));
                using (var measuredWith = Font.FromHfont(nativeFont))
                    Assert.That(measuredWith.Name, Is.EqualTo(font.Name));
            }
        }

        [Test]
        public void DisabledDarkTextBoxDrawsItsOwnTextAndKeepsAPasswordMasked()
        {
            var previous = UiTheme.Current;
            try
            {
                UiTheme.Current = UiTheme.Dark;
                using (var textBox = new DarkTextBox())
                {
                    textBox.UseSystemPasswordChar = true;
                    textBox.Text = "hunter2";

                    textBox.Enabled = false;

                    // A disabled edit control draws in the system gray; the panel draws the
                    // text instead, and must draw what the box showed, not the clear text.
                    Assert.That(textBox.InnerTextBox.Visible, Is.False);
                    Assert.That(textBox.DisplayText, Has.Length.EqualTo("hunter2".Length));
                    Assert.That(textBox.DisplayText.Distinct().Count(), Is.EqualTo(1));
                    Assert.That("hunter2", Does.Not.Contain(textBox.DisplayText.Substring(0, 1)));

                    textBox.Enabled = true;

                    Assert.That(textBox.InnerTextBox.Visible, Is.True);
                }
            }
            finally
            {
                UiTheme.Current = previous;
            }
        }

        // Gives the test access to the protected painting members.
        private sealed class ProbedProgressBar : DarkProgressBar
        {
            public bool PaintsItself => GetStyle(ControlStyles.UserPaint);

            public void PaintOn(Graphics graphics)
            {
                using (var e = new PaintEventArgs(graphics, ClientRectangle))
                    OnPaint(e);
            }
        }

        [Test]
        public void DarkProgressBarIsPaintedFromThePalette()
        {
            var previous = UiTheme.Current;
            try
            {
                UiTheme.Current = UiTheme.Dark;
                using (var form = new Form())
                using (var progressBar = new ProbedProgressBar())
                using (var bitmap = new Bitmap(120, 16))
                using (var graphics = Graphics.FromImage(bitmap))
                {
                    progressBar.Style = ProgressBarStyle.Marquee;
                    progressBar.Size = bitmap.Size;
                    form.Controls.Add(progressBar);
                    Assert.That(progressBar.PaintsItself, Is.False);

                    UiTheme.Dark.ApplyTo(form);

                    // The stock bar ignores colors and stays light, so in dark mode the
                    // control takes over painting and draws its frame and track itself. The
                    // marquee block rests at the left edge.
                    Assert.That(progressBar.PaintsItself, Is.True);
                    progressBar.PaintOn(graphics);
                    Assert.That(bitmap.GetPixel(0, 8).ToArgb(), Is.EqualTo(UiTheme.Dark.BorderColor.ToArgb()));
                    Assert.That(bitmap.GetPixel(100, 8).ToArgb(), Is.EqualTo(UiTheme.Dark.Surface.ToArgb()));
                    Assert.That(bitmap.GetPixel(10, 8).ToArgb(), Is.EqualTo(UiTheme.Dark.Selection.ToArgb()));

                    UiTheme.Light.ApplyTo(form);

                    Assert.That(progressBar.PaintsItself, Is.False);
                }
            }
            finally
            {
                UiTheme.Current = previous;
            }
        }

        [Test]
        public void MessageBoxCentersOnTheScreenWhenItsOwnerIsNotOnScreen()
        {
            using (var owner = new Form())
            {
                // A window that exists but is not shown, like a hidden or minimized owner.
                Assert.That(owner.Handle, Is.Not.EqualTo(IntPtr.Zero));

                using (var form = new DarkMessageBoxForm(
                    "The service did not start.", "ProxiFyre service", MessageBoxButtons.OK,
                    MessageBoxIcon.Error, MessageBoxDefaultButton.Button1, owner))
                {
                    Assert.That(form.StartPosition, Is.EqualTo(FormStartPosition.CenterScreen));
                }
            }

            using (var form = new DarkMessageBoxForm(
                "The service did not start.", "ProxiFyre service", MessageBoxButtons.OK,
                MessageBoxIcon.Error, MessageBoxDefaultButton.Button1))
            {
                Assert.That(form.StartPosition, Is.EqualTo(FormStartPosition.CenterParent));
            }
        }

        [Test]
        public void MessageBoxHonorsTheTextOptions()
        {
            using (var form = new DarkMessageBoxForm(
                "Saved.", "ProxiFyre", MessageBoxButtons.OK, MessageBoxIcon.None,
                MessageBoxDefaultButton.Button1))
            {
                Assert.That(form.Controls.OfType<Label>().Single().TextAlign, Is.EqualTo(ContentAlignment.TopLeft));
                Assert.That(form.RightToLeft, Is.EqualTo(RightToLeft.No));
            }

            using (var form = new DarkMessageBoxForm(
                "Saved.", "ProxiFyre", MessageBoxButtons.OK, MessageBoxIcon.None,
                MessageBoxDefaultButton.Button1, null, MessageBoxOptions.RightAlign))
            {
                Assert.That(form.Controls.OfType<Label>().Single().TextAlign, Is.EqualTo(ContentAlignment.TopRight));
            }

            using (var form = new DarkMessageBoxForm(
                "Saved.", "ProxiFyre", MessageBoxButtons.OK, MessageBoxIcon.None,
                MessageBoxDefaultButton.Button1, null, MessageBoxOptions.RtlReading))
            {
                Assert.That(form.RightToLeft, Is.EqualTo(RightToLeft.Yes));
            }
        }

        [Test]
        public void TextBoxIsNamedByTheLabelInFrontOfIt()
        {
            using (var form = new Form())
            using (var label = new Label())
            using (var textBox = new DarkTextBox())
            {
                label.Text = "&Host:";
                label.TabIndex = 0;
                textBox.TabIndex = 1;
                form.Controls.Add(label);
                form.Controls.Add(textBox);

                // The edit control sits inside the themed panel; assistive technology must
                // still be given the field's label as its name.
                Assert.That(textBox.InnerTextBox.AccessibilityObject.Name, Is.EqualTo("Host:"));
            }
        }

        [Test]
        public void DisabledDarkTextBoxStaysReadableForAssistiveTechnology()
        {
            var previous = UiTheme.Current;
            try
            {
                UiTheme.Current = UiTheme.Dark;
                using (var form = new Form())
                using (var label = new Label())
                using (var textBox = new DarkTextBox())
                using (var passwordLabel = new Label())
                using (var passwordBox = new DarkTextBox())
                {
                    label.Text = "Server &override:";
                    label.TabIndex = 0;
                    textBox.TabIndex = 1;
                    textBox.Text = "9.9.9.9";
                    passwordLabel.Text = "&Password:";
                    passwordLabel.TabIndex = 2;
                    passwordBox.TabIndex = 3;
                    passwordBox.UseSystemPasswordChar = true;
                    passwordBox.Text = "hunter2";
                    form.Controls.AddRange(new Control[] { label, textBox, passwordLabel, passwordBox });

                    Assert.That(textBox.AccessibilityObject.Role, Is.Not.EqualTo(AccessibleRole.Text));

                    textBox.Enabled = false;
                    passwordBox.Enabled = false;

                    // The inner edit control is hidden while the panel draws the text, so the
                    // panel stands in for it.
                    var field = textBox.AccessibilityObject;
                    Assert.That(field.Role, Is.EqualTo(AccessibleRole.Text));
                    Assert.That(field.Name, Is.EqualTo("Server override:"));
                    Assert.That(field.Value, Is.EqualTo("9.9.9.9"));
                    Assert.That(field.State & AccessibleStates.ReadOnly, Is.EqualTo(AccessibleStates.ReadOnly));

                    var password = passwordBox.AccessibilityObject;
                    Assert.That(password.Value, Is.Not.EqualTo("hunter2"));
                    Assert.That(password.State & AccessibleStates.Protected, Is.EqualTo(AccessibleStates.Protected));
                }
            }
            finally
            {
                UiTheme.Current = previous;
            }
        }

        [Test]
        public void MessageBoxIconIsLoadedAtTheSizeItIsShownAt()
        {
            using (var stock = DarkMessageBoxForm.CreateIconBitmap(MessageBoxIcon.Warning, 32))
            using (var scaled = DarkMessageBoxForm.CreateIconBitmap(MessageBoxIcon.Warning, 64))
            {
                Assert.That(stock.Width, Is.EqualTo(32));
                // At 200% scaling the 32px icon would be stretched to twice its size.
                Assert.That(scaled.Size, Is.EqualTo(new Size(64, 64)));
            }
        }

        // Gives the tests access to the protected drawing members.
        private sealed class ProbedComboBox : ComboBox
        {
            public void DrawItemOn(Graphics graphics, Rectangle bounds, int index)
            {
                OnDrawItem(new DrawItemEventArgs(graphics, Font, bounds, index, DrawItemState.None));
            }
        }

        private sealed class ProbedTextBox : DarkTextBox
        {
            public void PaintOn(Graphics graphics)
            {
                using (var e = new PaintEventArgs(graphics, ClientRectangle))
                    OnPaint(e);
            }
        }

        [Test]
        public void DarkComboBoxShowsAnAmpersandInAnItem()
        {
            using (var comboBox = new ProbedComboBox())
            {
                comboBox.DropDownStyle = ComboBoxStyle.DropDownList;
                comboBox.Items.Add("MMMM");
                comboBox.Items.Add("MM&MM");
                UiTheme.Dark.ApplyTo(comboBox);

                // Taken as a mnemonic marker, the ampersand would not be drawn and both items
                // would be equally wide.
                Assert.That(RightmostInk(comboBox, 1), Is.GreaterThan(RightmostInk(comboBox, 0)));
            }
        }

        private static int RightmostInk(ProbedComboBox comboBox, int index)
        {
            using (var bitmap = new Bitmap(200, 24))
            using (var graphics = Graphics.FromImage(bitmap))
            {
                comboBox.DrawItemOn(graphics, new Rectangle(Point.Empty, bitmap.Size), index);
                var background = UiTheme.Dark.Surface.ToArgb();
                for (var x = bitmap.Width - 1; x >= 0; x--)
                {
                    for (var y = 0; y < bitmap.Height; y++)
                    {
                        if (bitmap.GetPixel(x, y).ToArgb() != background)
                            return x;
                    }
                }
                return -1;
            }
        }

        [Test]
        public void TextBoxShowsTheWholeLineOfTheWindowFont(
            [Values(1F, 1.25F, 1.5F, 1.75F, 2F, 2.5F, 3F)] float scale,
            [Values(false, true)] bool dark)
        {
            var previous = UiTheme.Current;
            try
            {
                UiTheme.Current = dark ? UiTheme.Dark : UiTheme.Light;
                using (var font = new Font("Segoe UI", 9F * scale))
                using (var form = new Form())
                using (var textBox = new DarkTextBox { Size = new Size(200, 23) })
                using (var stock = new TextBox { BorderStyle = textBox.InnerTextBox.BorderStyle })
                {
                    // The designer's order: the controls join the window while it still has the
                    // default font, which has a shorter line, and the window gets its own later.
                    form.Controls.Add(stock);
                    form.Controls.Add(textBox);
                    form.Font = font;
                    textBox.Scale(new SizeF(scale, scale));

                    var inner = textBox.InnerTextBox;
                    Assert.Multiple(() =>
                    {
                        Assert.That(inner.Font, Is.EqualTo(font));
                        Assert.That(inner.Height, Is.GreaterThanOrEqualTo(font.Height));
                        Assert.That(inner.Height, Is.EqualTo(stock.Height));
                        Assert.That(inner.Bottom, Is.LessThanOrEqualTo(textBox.ClientSize.Height));
                    });
                }
            }
            finally
            {
                UiTheme.Current = previous;
            }
        }

        [Test]
        public void DisabledDarkTextBoxDoesNotCutOffDescendersWhenScaled()
        {
            var previous = UiTheme.Current;
            try
            {
                UiTheme.Current = UiTheme.Dark;
                // The 23px box, its padding and the 9pt font as they are at 150% scaling.
                var actual = LowestInkOfDisabledText(34);

                Assert.That(actual, Is.GreaterThan(0));
                Assert.That(actual, Is.EqualTo(LowestInkOfDisabledText(80)));
            }
            finally
            {
                UiTheme.Current = previous;
            }
        }

        private static int LowestInkOfDisabledText(int height)
        {
            using (var font = new Font("Segoe UI", 13.5f))
            using (var textBox = new ProbedTextBox())
            using (var bitmap = new Bitmap(200, height))
            using (var graphics = Graphics.FromImage(bitmap))
            {
                textBox.Font = font;
                textBox.Padding = new Padding(8, 6, 8, 6);
                textBox.Size = bitmap.Size;
                textBox.Text = "gypq[]";
                textBox.Enabled = false;

                graphics.Clear(textBox.BackColor);
                textBox.PaintOn(graphics);

                // Inside the border.
                for (var y = height - 2; y > 0; y--)
                {
                    for (var x = 1; x < bitmap.Width - 1; x++)
                    {
                        if (bitmap.GetPixel(x, y).ToArgb() != textBox.BackColor.ToArgb())
                            return y;
                    }
                }
                return -1;
            }
        }

        [Test]
        public void MessageBoxMakesRoomWhenItsTextWrapsMoreThanMeasured()
        {
            using (var form = new DarkMessageBoxForm(
                "Uninstall the ProxiFyre Windows service? The configuration and the logs are kept.",
                "Uninstall service", MessageBoxButtons.YesNo, MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2))
            using (var largerFont = new Font(form.Font.FontFamily, form.Font.Size * 2f))
            {
                var label = form.Controls.OfType<Label>().Single();
                var fittingHeight = label.Height;
                form.FitMessage();
                Assert.That(label.Height, Is.EqualTo(fittingHeight), "a fitting label must be left alone");

                // Stands in for a DPI change after which the text needs more lines.
                label.Font = largerFont;
                form.FitMessage();

                var needed = TextRenderer.MeasureText(label.Text, label.Font,
                    new Size(label.Width, int.MaxValue),
                    TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl | TextFormatFlags.NoPrefix);
                Assert.That(label.Height, Is.GreaterThan(fittingHeight));
                Assert.That(label.Height, Is.GreaterThanOrEqualTo(needed.Height));
                foreach (var button in form.Controls.OfType<Button>())
                {
                    Assert.That(button.Top, Is.GreaterThanOrEqualTo(label.Bottom));
                    Assert.That(form.ClientRectangle.Contains(button.Bounds), Is.True);
                }
            }
        }

        [Test]
        public void MessageBoxExposesItsMessageToAssistiveTechnology()
        {
            using (var form = new DarkMessageBoxForm(
                "Uninstall the ProxiFyre Windows service?", "Uninstall service",
                MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2))
            {
                Assert.That(form.AccessibleRole, Is.EqualTo(AccessibleRole.Dialog));
                Assert.That(form.AccessibleDescription, Is.EqualTo("Uninstall the ProxiFyre Windows service?"));
            }
        }

        [Test]
        public void TextBoxIsReachableWithTab()
        {
            using (var textBox = new DarkTextBox())
            {
                // The wrapping panel is not selectable, so the inner box must be the tab stop.
                Assert.That(textBox.InnerTextBox.TabStop, Is.True);
            }
        }

        [Test]
        public void LightThemeLeavesTheStockAppearanceInPlace()
        {
            using (var form = new Form())
            using (var button = new Button { UseVisualStyleBackColor = true })
            using (var checkBox = new CheckBox { UseVisualStyleBackColor = true })
            using (var tabControl = new TabControl())
            using (var tabPage = new TabPage { UseVisualStyleBackColor = true })
            using (var statusStrip = new StatusStrip())
            using (var numeric = new NumericUpDown())
            {
                tabControl.TabPages.Add(tabPage);
                form.Controls.AddRange(new Control[] { button, checkBox, tabControl, statusStrip, numeric });

                UiTheme.Light.ApplyTo(form);

                // Assigning BackColor turns UseVisualStyleBackColor off, so the theme must
                // turn it back on last; otherwise buttons and tab pages lose their themed
                // surface in light mode.
                Assert.That(button.UseVisualStyleBackColor, Is.True);
                Assert.That(checkBox.UseVisualStyleBackColor, Is.True);
                Assert.That(tabPage.UseVisualStyleBackColor, Is.True);
                // A status strip is system-rendered by default.
                Assert.That(statusStrip.RenderMode, Is.EqualTo(ToolStripRenderMode.System));
                Assert.That(numeric.BorderStyle, Is.EqualTo(BorderStyle.Fixed3D));
            }
        }

        private const int DwmUseImmersiveDarkMode = 20;
        private const int DwmCloaked = 14;
        private const int DwmCloakedByApp = 1;

        [DllImport("dwmapi.dll")]
        private static extern int DwmGetWindowAttribute(IntPtr hwnd, int attribute, out int value, int size);

        private static bool IsCloaked(Form form)
        {
            // Cloaking exists since Windows 8; on Windows 7 windows are shown as they paint.
            Assume.That(UiTheme.GetWindowsBuildNumber(), Is.GreaterThanOrEqualTo(9200));
            Assert.That(DwmGetWindowAttribute(form.Handle, DwmCloaked, out var value, sizeof(int)), Is.Zero);
            return (value & DwmCloakedByApp) != 0;
        }

        private static Form CreateFormWithChild(List<bool> cloakedAtChildPaint)
        {
            var form = new Form { StartPosition = FormStartPosition.Manual, Location = new Point(20, 20) };
            var child = new Panel { Dock = DockStyle.Fill };
            child.Paint += (sender, e) => cloakedAtChildPaint.Add(IsCloaked(form));
            form.Controls.Add(child);
            return form;
        }

        [Test]
        public void DarkFormIsCloakedUntilItsControlsArePainted()
        {
            var cloakedAtChildPaint = new List<bool>();
            using (var form = CreateFormWithChild(cloakedAtChildPaint))
            {
                UiTheme.Dark.ApplyTo(form);
                var cloakedAtShown = true;
                form.Shown += (sender, e) => cloakedAtShown = IsCloaked(form);

                form.Show();
                Assert.That(IsCloaked(form), Is.True, "nothing is painted yet");
                Application.DoEvents();

                Assert.That(cloakedAtChildPaint, Is.Not.Empty);
                Assert.That(cloakedAtChildPaint[0], Is.True, "the first paint happens out of sight");
                // A dialog opened from here would inherit the cloak and be invisible.
                Assert.That(cloakedAtShown, Is.False, "later Shown handlers run with the form uncloaked");
                Assert.That(IsCloaked(form), Is.False);
            }
        }

        [Test]
        public void DarkFormStaysUncloakedWhenItsHandleIsRecreated()
        {
            using (var form = CreateFormWithChild(new List<bool>()))
            {
                UiTheme.Dark.ApplyTo(form);
                form.Show();
                Application.DoEvents();
                var firstHandle = form.Handle;

                // Shown is not raised again for the new handle, so nothing would uncloak it.
                form.ShowInTaskbar = false;
                Application.DoEvents();

                Assert.That(form.Handle, Is.Not.EqualTo(firstHandle));
                Assert.That(IsCloaked(form), Is.False);
            }
        }

        [Test]
        public void HiddenDarkFormIsPaintedBeforeItIsShownAgain()
        {
            var cloakedAtChildPaint = new List<bool>();
            using (var form = CreateFormWithChild(cloakedAtChildPaint))
            {
                UiTheme.Dark.ApplyTo(form);
                form.Show();
                Application.DoEvents();
                form.Hide();
                Application.DoEvents();
                cloakedAtChildPaint.Clear();

                UiTheme.Dark.ShowAgain(form, form.Show);

                Assert.That(form.Visible, Is.True);
                Assert.That(cloakedAtChildPaint, Is.Not.Empty);
                Assert.That(cloakedAtChildPaint[0], Is.True);
                Assert.That(IsCloaked(form), Is.False);

                // A failure while showing must not leave an invisible window behind.
                form.Hide();
                Assert.Throws<InvalidOperationException>(() => UiTheme.Dark.ShowAgain(form,
                    () => throw new InvalidOperationException()));
                Assert.That(IsCloaked(form), Is.False);
            }
        }

        [Test]
        public void FormIsUncloakedForTheMessageAboutAFailedFirstPaint()
        {
            var cloakedStates = new List<bool>();
            using (var form = CreateFormWithChild(new List<bool>()))
            {
                var failures = 0;
                form.Controls[0].Paint += (sender, e) =>
                {
                    if (failures++ == 0)
                        throw new InvalidOperationException("The first paint fails.");
                };
                // What Program.OnThreadException does before it shows the message box.
                ThreadExceptionEventHandler handler = (sender, e) =>
                {
                    cloakedStates.Add(IsCloaked(form));
                    UiTheme.UncloakOpenForms();
                    cloakedStates.Add(IsCloaked(form));
                };
                Application.ThreadException += handler;
                try
                {
                    UiTheme.Dark.ApplyTo(form);
                    form.Show();
                    Application.DoEvents();
                }
                finally
                {
                    Application.ThreadException -= handler;
                }

                Assert.That(cloakedStates, Is.EqualTo(new[] { true, false }));
                Assert.That(IsCloaked(form), Is.False);
            }
        }

        [Test]
        public void LightFormIsNeverCloaked()
        {
            var cloakedAtChildPaint = new List<bool>();
            using (var form = CreateFormWithChild(cloakedAtChildPaint))
            {
                // Going back to the light theme takes the dark theme's handlers off again.
                UiTheme.Dark.ApplyTo(form);
                UiTheme.Light.ApplyTo(form);

                form.Show();
                Assert.That(IsCloaked(form), Is.False);
                Application.DoEvents();
                form.Hide();
                UiTheme.Light.ShowAgain(form, form.Show);
                Application.DoEvents();

                Assert.That(cloakedAtChildPaint, Is.Not.Empty);
                Assert.That(cloakedAtChildPaint, Has.None.True);
            }
        }

        [Test]
        public void EveryDarkDialogGetsADarkTitleBarAndIsCloakedAtFirst()
        {
            var previous = UiTheme.Current;
            try
            {
                UiTheme.Current = UiTheme.Dark;
                var forms = new Func<Form>[]
                {
                    () => new MainForm(),
                    () => new InputDialog("Test", "Value:"),
                    () => new ProcessPickerForm(),
                    () => new ProxyRuleEditorForm(null, 0, null, false),
                    () => new DarkMessageBoxForm("Text", "Caption", MessageBoxButtons.OK, MessageBoxIcon.None,
                        MessageBoxDefaultButton.Button1)
                };
                foreach (var create in forms)
                {
                    using (var form = create())
                    {
                        // The main window resolves the theme from the saved settings.
                        if (form is MainForm)
                        {
                            UiTheme.Current = UiTheme.Dark;
                            UiTheme.Dark.ApplyTo(form);
                        }

                        Assert.That(IsCloaked(form), Is.True, form.GetType().Name);
                        Assert.That(DwmGetWindowAttribute(form.Handle, DwmUseImmersiveDarkMode, out var dark,
                            sizeof(int)), Is.Zero, form.GetType().Name);
                        Assert.That(dark, Is.Not.Zero, form.GetType().Name);
                    }
                }
            }
            finally
            {
                UiTheme.Current = previous;
            }
        }

        [Test]
        public void TextBoxIsAStockTextBoxInLightModeAndBorderlessInDarkMode()
        {
            var previous = UiTheme.Current;
            try
            {
                UiTheme.Current = UiTheme.Light;
                using (var textBox = new DarkTextBox())
                {
                    // The inner box draws its own system border and fills the panel.
                    Assert.That(textBox.InnerTextBox.BorderStyle, Is.EqualTo(BorderStyle.Fixed3D));
                    Assert.That(textBox.Padding, Is.EqualTo(Padding.Empty));
                }

                UiTheme.Current = UiTheme.Dark;
                using (var textBox = new DarkTextBox())
                {
                    // The panel draws the border around a borderless, inset inner box.
                    Assert.That(textBox.InnerTextBox.BorderStyle, Is.EqualTo(BorderStyle.None));
                    Assert.That(textBox.Padding, Is.Not.EqualTo(Padding.Empty));
                }
            }
            finally
            {
                UiTheme.Current = previous;
            }
        }

        [Test]
        public void DarkThemeLetsLabelsAndCheckBoxesTakeTheirContainersColor()
        {
            using (var form = new Form())
            using (var tabControl = new TabControl())
            using (var tabPage = new TabPage())
            using (var toolbar = new FlowLayoutPanel())
            using (var label = new Label())
            using (var checkBox = new CheckBox())
            using (var toolbarLabel = new Label())
            {
                toolbar.Controls.Add(toolbarLabel);
                tabPage.Controls.AddRange(new Control[] { label, checkBox, toolbar });
                tabControl.TabPages.Add(tabPage);
                form.Controls.Add(tabControl);

                UiTheme.Dark.ApplyTo(form);

                // A fixed background color would show as a darker box on the page.
                Assert.That(tabPage.BackColor, Is.EqualTo(UiTheme.Dark.Surface));
                Assert.That(label.BackColor, Is.EqualTo(tabPage.BackColor));
                Assert.That(checkBox.BackColor, Is.EqualTo(tabPage.BackColor));
                Assert.That(toolbar.BackColor, Is.EqualTo(tabPage.BackColor));
                Assert.That(toolbarLabel.BackColor, Is.EqualTo(tabPage.BackColor));
            }
        }

        [Test]
        public void ThemesKeepTheStockGridHeaderStyleApartFromItsColors()
        {
            using (var stock = new DataGridView())
            {
                foreach (var theme in new[] { UiTheme.Light, UiTheme.Dark })
                {
                    using (var form = new Form())
                    using (var grid = new DataGridView())
                    {
                        form.Controls.Add(grid);

                        theme.ApplyTo(form);

                        // Header text wraps by default; a bare replacement style loses that.
                        Assert.That(grid.ColumnHeadersDefaultCellStyle.WrapMode,
                            Is.EqualTo(stock.ColumnHeadersDefaultCellStyle.WrapMode));
                        Assert.That(grid.ColumnHeadersDefaultCellStyle.Alignment,
                            Is.EqualTo(stock.ColumnHeadersDefaultCellStyle.Alignment));
                    }
                }
            }
        }

        [Test]
        public void DarkThemeGivesAThemedListBoxAFrame()
        {
            using (var form = new Form())
            using (var listBox = new DarkListBox())
            {
                form.Controls.Add(listBox);

                UiTheme.Dark.ApplyTo(form);

                // Without a frame the list is invisible on a page of the same color.
                Assert.That(listBox.BorderStyle, Is.EqualTo(BorderStyle.FixedSingle));
            }
        }

        [Test]
        public void MessageTooLongForTheScreenScrollsAndKeepsItsButtonsReachable()
        {
            var text = string.Join(Environment.NewLine,
                Enumerable.Repeat("The service reported an error while starting; see the log for details.", 400));
            using (var form = new DarkMessageBoxForm(
                text, "ProxiFyre service", MessageBoxButtons.YesNo, MessageBoxIcon.Error,
                MessageBoxDefaultButton.Button2))
            {
                var workingArea = Screen.PrimaryScreen.WorkingArea;

                Assert.That(form.ClientSize.Height, Is.LessThan(workingArea.Height));
                Assert.That(form.ClientSize.Width, Is.LessThan(workingArea.Width));
                foreach (var button in form.Controls.OfType<Button>())
                    Assert.That(form.ClientRectangle.Contains(button.Bounds), Is.True);

                // The text is in a scrolling area, and is taller than that area.
                var scrollArea = form.Controls.OfType<Panel>().Single();
                Assert.That(scrollArea.AutoScroll, Is.True);
                Assert.That(form.ClientRectangle.Contains(scrollArea.Bounds), Is.True);
                Assert.That(scrollArea.Controls.OfType<Label>().Single().Height,
                    Is.GreaterThan(scrollArea.Height));
            }
        }

        [Test]
        public void DarkThemeKeepsTheNumericBorderItsOutlineIsPaintedIn()
        {
            using (var form = new Form())
            using (var numeric = new DarkNumericUpDown())
            {
                form.Controls.Add(numeric);

                UiTheme.Dark.ApplyTo(form);

                // Without a border style the inner edit and spin buttons cover the whole
                // control and clip the themed outline away.
                Assert.That(numeric.BorderStyle, Is.Not.EqualTo(BorderStyle.None));
            }
        }

        [Test]
        public void MessageBoxChoiceButtonsAnswerToTheirInitialLetter()
        {
            using (var form = new DarkMessageBoxForm(
                "Continue?", "Prompt", MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question,
                MessageBoxDefaultButton.Button1))
            {
                var texts = form.Controls.OfType<Button>().OrderBy(b => b.TabIndex).Select(b => b.Text).ToArray();
                Assert.That(texts, Is.EqualTo(new[] { "&Yes", "&No", "Cancel" }));
            }
        }

        [TestCase(MessageBoxButtons.OK, MessageBoxDefaultButton.Button1, DialogResult.OK)]
        [TestCase(MessageBoxButtons.OKCancel, MessageBoxDefaultButton.Button2, DialogResult.Cancel)]
        [TestCase(MessageBoxButtons.YesNo, MessageBoxDefaultButton.Button1, DialogResult.Yes)]
        [TestCase(MessageBoxButtons.YesNo, MessageBoxDefaultButton.Button2, DialogResult.No)]
        [TestCase(MessageBoxButtons.YesNo, MessageBoxDefaultButton.Button3, DialogResult.Yes)]
        [TestCase(MessageBoxButtons.YesNoCancel, MessageBoxDefaultButton.Button3, DialogResult.Cancel)]
        [TestCase(MessageBoxButtons.AbortRetryIgnore, MessageBoxDefaultButton.Button2, DialogResult.Retry)]
        public void MessageBoxDefaultFollowsTheRequestedButton(
            MessageBoxButtons buttons, MessageBoxDefaultButton defaultButton, DialogResult expected)
        {
            Assert.That(DarkMessageBoxForm.GetDefaultResult(buttons, defaultButton), Is.EqualTo(expected));
        }

        [TestCase(MessageBoxButtons.OK, DialogResult.OK)]
        [TestCase(MessageBoxButtons.OKCancel, DialogResult.Cancel)]
        [TestCase(MessageBoxButtons.YesNoCancel, DialogResult.Cancel)]
        [TestCase(MessageBoxButtons.RetryCancel, DialogResult.Cancel)]
        [TestCase(MessageBoxButtons.YesNo, DialogResult.None)]
        [TestCase(MessageBoxButtons.AbortRetryIgnore, DialogResult.None)]
        public void MessageBoxEscapeNeverChoosesAnAffirmativeAnswer(
            MessageBoxButtons buttons, DialogResult expected)
        {
            Assert.That(DarkMessageBoxForm.GetCancelResult(buttons), Is.EqualTo(expected));
        }

        [Test]
        public void ConfirmationDefaultingToNoFocusesNoAndIgnoresEscape()
        {
            using (var form = new DarkMessageBoxForm(
                "Remove the selected proxy rule?", "Remove proxy rule",
                MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2))
            {
                var no = form.Controls.OfType<Button>().Single(b => b.DialogResult == DialogResult.No);

                // The focused button answers Enter and Space, so the default must have focus,
                // not merely be the AcceptButton.
                Assert.That(form.ActiveControl, Is.SameAs(no));
                Assert.That(form.AcceptButton, Is.SameAs(no));
                // Esc and the close box must not answer a Yes/No prompt.
                Assert.That(form.CancelButton, Is.Null);
                Assert.That(form.ControlBox, Is.False);
            }
        }

        [Test]
        public void MessageBoxTextLabelIsAtLeastAsWideAsItsTextWasMeasured()
        {
            // Short enough to fit on one line with any message box font.
            const string text = "Remove the selected exclusion?";
            using (var form = new DarkMessageBoxForm(
                text, "Remove exclusion", MessageBoxButtons.OK, MessageBoxIcon.Information, MessageBoxDefaultButton.Button1))
            {
                var label = form.Controls.OfType<Label>().Single();
                var measured = TextRenderer.MeasureText(text, form.Font,
                    new System.Drawing.Size(int.MaxValue, int.MaxValue),
                    TextFormatFlags.Left | TextFormatFlags.NoPrefix);

                // A narrower label would wrap the last word onto a line that is clipped.
                Assert.That(label.Width, Is.GreaterThanOrEqualTo(measured.Width));
                Assert.That(label.Height, Is.GreaterThanOrEqualTo(measured.Height));
                Assert.That(label.Right, Is.LessThanOrEqualTo(form.ClientSize.Width));
            }
        }

        [Test]
        public void LightThemeUsesTheSystemMessageBox()
        {
            // The light UI keeps the stock message box; only the dark palette needs the
            // themed dialog, and even then not for a box on another desktop.
            Assert.That(DarkMessageBox.UsesSystemMessageBox(UiTheme.Light, 0), Is.True);
            Assert.That(DarkMessageBox.UsesSystemMessageBox(UiTheme.Dark, 0), Is.False);
            Assert.That(DarkMessageBox.UsesSystemMessageBox(UiTheme.Dark, MessageBoxOptions.RightAlign), Is.False);
            Assert.That(DarkMessageBox.UsesSystemMessageBox(UiTheme.Dark, MessageBoxOptions.RtlReading), Is.False);
            Assert.That(DarkMessageBox.UsesSystemMessageBox(UiTheme.Dark, MessageBoxOptions.DefaultDesktopOnly), Is.True);
            Assert.That(DarkMessageBox.UsesSystemMessageBox(UiTheme.Dark, MessageBoxOptions.ServiceNotification), Is.True);
        }

        [Test]
        public void MessageBoxButtonsGrowWithTheMessageFont()
        {
            var results = DarkMessageBoxForm.GetButtonResults(MessageBoxButtons.YesNoCancel);
            using (var message = SystemFonts.MessageBoxFont)
            using (var stock = new Font(message.FontFamily, 9f))
            using (var large = new Font(message.FontFamily, 18f))
            {
                var stockSize = DarkMessageBoxForm.MeasureButtonSize(results, stock, 1f);
                var largeSize = DarkMessageBoxForm.MeasureButtonSize(results, large, 1f);

                // Never smaller than the classic button.
                Assert.That(stockSize.Width, Is.GreaterThanOrEqualTo(75));
                Assert.That(stockSize.Height, Is.GreaterThanOrEqualTo(23));

                // A font enlarged through the Windows text size setting must not be clipped.
                Assert.That(largeSize.Height, Is.GreaterThan(stockSize.Height));
                foreach (var result in results)
                {
                    var caption = TextRenderer.MeasureText(DarkMessageBoxForm.GetButtonText(result), large,
                        new System.Drawing.Size(int.MaxValue, int.MaxValue), TextFormatFlags.SingleLine);
                    Assert.That(largeSize.Width, Is.GreaterThan(caption.Width));
                    Assert.That(largeSize.Height, Is.GreaterThan(caption.Height));
                }

                // The size is returned in 96 DPI units: at 200% the same pixels are half as many.
                var scaled = DarkMessageBoxForm.MeasureButtonSize(results, large, 2f);
                Assert.That(scaled.Height, Is.LessThan(largeSize.Height));
            }
        }

        [Test]
        public void MessageBoxButtonsShareOneSizeAndFitTheirCaptions()
        {
            using (var form = new DarkMessageBoxForm(
                "Save despite these warnings?", "Configuration warnings", MessageBoxButtons.YesNoCancel,
                MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2))
            {
                var buttons = form.Controls.OfType<Button>().OrderBy(button => button.Left).ToArray();
                Assert.That(buttons.Length, Is.EqualTo(3));
                foreach (var button in buttons)
                {
                    var caption = TextRenderer.MeasureText(button.Text, button.Font,
                        new System.Drawing.Size(int.MaxValue, int.MaxValue), TextFormatFlags.SingleLine);
                    Assert.That(button.Size, Is.EqualTo(buttons[0].Size));
                    Assert.That(button.Width, Is.GreaterThan(caption.Width));
                    Assert.That(button.Height, Is.GreaterThan(caption.Height));
                    Assert.That(button.Bottom, Is.LessThanOrEqualTo(form.ClientSize.Height));
                }

                // In order, without overlapping, inside the dialog.
                Assert.That(buttons[1].Left, Is.GreaterThanOrEqualTo(buttons[0].Right));
                Assert.That(buttons[2].Left, Is.GreaterThanOrEqualTo(buttons[1].Right));
                Assert.That(buttons[2].Right, Is.LessThanOrEqualTo(form.ClientSize.Width));
            }
        }
    }
}
