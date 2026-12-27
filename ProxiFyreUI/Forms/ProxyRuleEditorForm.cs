using ProxiFyre.Configuration;
using ProxiFyreUI.Infrastructure;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Windows.Forms;

namespace ProxiFyreUI.Forms
{
    internal partial class ProxyRuleEditorForm : Form
    {
        private readonly ConfigurationValidator _validator = new ConfigurationValidator();
        private readonly ConfigurationSerializer _serializer = new ConfigurationSerializer();
        private readonly int _ruleIndex;
        private readonly bool _hasLaterRules;
        private readonly bool _hasEnabledLaterRules;
        private readonly bool _isDnsProxy;
        private readonly bool _otherRulesUseInheritance;
        private bool _initializing;
        private bool _enabledChangedByUser;
        private bool _includeChildrenChangedByUser;
        private bool _confirmedInvalidCertificate;
        private string[] _unsupportedProtocols = new string[0];
        private string[] _unsupportedAddressFamilies = new string[0];
        private UiTheme _theme = UiTheme.Light;

        /// <param name="laterRules">The rules after this one in the configuration, in order;
        /// null or empty when the rule is last. They decide the catch-all ordering warning, which
        /// must agree with <see cref="ConfigurationValidator"/>.</param>
        /// <param name="isDnsProxy">DNS is in Proxy mode and routes through this rule, so the
        /// rule must stay enabled (the validator's DNS_PROXY_DISABLED).</param>
        /// <param name="otherRulesUseInheritance">An enabled rule other than this one uses
        /// includeChildren, so the engine applies a catch-all after every other rule.</param>
        public ProxyRuleEditorForm(ProxyRule rule, int ruleIndex, IEnumerable<ProxyRule> laterRules,
            bool isDnsProxy, bool otherRulesUseInheritance = false)
        {
            _ruleIndex = Math.Max(0, ruleIndex);
            _isDnsProxy = isDnsProxy;
            _otherRulesUseInheritance = otherRulesUseInheritance;
            var later = (laterRules ?? Enumerable.Empty<ProxyRule>()).ToList();
            _hasLaterRules = later.Count > 0;
            _hasEnabledLaterRules = later.Any(laterRule => laterRule != null && laterRule.Enabled);
            InitializeComponent();
            _initializing = true;
            LoadRule(rule ?? CreateDefaultRule());
            _initializing = false;
            ValidateInput();
            ApplyTheme();
        }

        private void ApplyTheme()
        {
            _theme = UiTheme.Current;
            _theme.ApplyTo(this);
            // ApplyTo repaints every label with the default text color; the deliberate hint and
            // warning colors come back from the palette.
            catchAllExplanationLabel.ForeColor = _theme.Warning;
            endpointNoteLabel.ForeColor = _theme.SubtleText;
            trafficNoteLabel.ForeColor = _theme.SubtleText;
            allowInvalidCertificateCheckBox.ForeColor = _theme.Error;
            tlsWarningLabel.ForeColor = _theme.Error;
            // ValidateInput re-derives the validation label's color from the palette.
            ValidateInput();
        }

        public ProxyRule ResultRule { get; private set; }

        private static ProxyRule CreateDefaultRule()
        {
            return new ProxyRule
            {
                AppNames = new List<string>(),
                Socks5Transport = "TCP",
                SupportedProtocols = new List<string> { "TCP", "UDP" },
                SupportedAddressFamilies = new List<string> { "IPv4", "IPv6" }
            };
        }

        private void LoadRule(ProxyRule rule)
        {
            ResultRule = _serializer.CloneRule(rule);
            enabledCheckBox.Checked = rule.Enabled;
            includeChildrenCheckBox.Checked = rule.IncludeChildren;
            var applications = rule.AppNames ?? new List<string>();
            catchAllCheckBox.Checked = applications.Any(value => value != null && value.Length == 0);
            foreach (var application in applications.Where(value => !string.IsNullOrEmpty(value)))
                applicationsListBox.Items.Add(application);

            ParseEndpoint(rule.Socks5ProxyEndpoint, out var host, out var port);
            hostTextBox.Text = host;
            portNumeric.Value = Math.Max(portNumeric.Minimum, Math.Min(portNumeric.Maximum, port));
            usernameTextBox.Text = rule.Username ?? string.Empty;
            passwordTextBox.Text = rule.Password ?? string.Empty;
            _unsupportedProtocols = (rule.SupportedProtocols ?? new List<string>())
                .Where(value => !string.Equals(value, "TCP", StringComparison.OrdinalIgnoreCase) &&
                                !string.Equals(value, "UDP", StringComparison.OrdinalIgnoreCase))
                .Select(value => value ?? "<null>").ToArray();
            _unsupportedAddressFamilies = (rule.SupportedAddressFamilies ?? new List<string>())
                .Where(value => !string.Equals(value, "IPv4", StringComparison.OrdinalIgnoreCase) &&
                                !string.Equals(value, "IPv6", StringComparison.OrdinalIgnoreCase))
                .Select(value => value ?? "<null>").ToArray();
            tcpCheckBox.Checked = rule.SupportedProtocols == null ||
                                  rule.SupportedProtocols.Any(value => string.Equals(value, "TCP", StringComparison.OrdinalIgnoreCase));
            udpCheckBox.Checked = rule.SupportedProtocols == null ||
                                  rule.SupportedProtocols.Any(value => string.Equals(value, "UDP", StringComparison.OrdinalIgnoreCase));
            ipv4CheckBox.Checked = rule.SupportedAddressFamilies == null ||
                                   rule.SupportedAddressFamilies.Any(value => string.Equals(value, "IPv4", StringComparison.OrdinalIgnoreCase));
            ipv6CheckBox.Checked = rule.SupportedAddressFamilies == null ||
                                   rule.SupportedAddressFamilies.Any(value => string.Equals(value, "IPv6", StringComparison.OrdinalIgnoreCase));
            string canonicalTransport;
            if (ConfigurationNormalizer.TryGetCanonicalTransport(rule.Socks5Transport, out canonicalTransport))
            {
                transportComboBox.SelectedIndex = canonicalTransport == "TLS" ? 1 : 0;
            }
            else
            {
                transportComboBox.Items.Add("Unsupported value: " + rule.Socks5Transport);
                transportComboBox.SelectedIndex = 2;
            }
            tlsServerNameTextBox.Text = rule.TlsServerName ?? string.Empty;
            tlsPinTextBox.Text = rule.TlsPinnedSha256 ?? string.Empty;
            allowInvalidCertificateCheckBox.Checked = rule.TlsAllowInvalidCertificate;
            _confirmedInvalidCertificate = InvalidCertificateConfirmationPolicy.IsPersistedSelectionConfirmed(
                rule.Socks5Transport, rule.TlsAllowInvalidCertificate);
            UpdateTransportControls();
            UpdateApplicationControls();
        }

        internal ProxyRule BuildCandidate()
        {
            var candidate = ResultRule == null
                ? new ProxyRule()
                : _serializer.CloneRule(ResultRule);

            candidate.Enabled = enabledCheckBox.Checked;
            // A flag ignored at load keeps being reported until the user sets Enabled here.
            if (_enabledChangedByUser)
                candidate.IgnoredEnabledFlag = null;
            candidate.IncludeChildren = includeChildrenCheckBox.Checked;
            if (_includeChildrenChangedByUser)
                candidate.IgnoredIncludeChildrenFlag = null;
            candidate.AppNames = applicationsListBox.Items.Cast<object>()
                .Select(item => item?.ToString())
                .Where(value => !string.IsNullOrEmpty(value))
                .ToList();
            if (catchAllCheckBox.Checked)
                candidate.AppNames.Add(string.Empty);
            candidate.Socks5ProxyEndpoint = hostTextBox.Text.Trim() + ":" + decimal.ToInt32(portNumeric.Value);
            candidate.Username = usernameTextBox.Text;
            candidate.Password = passwordTextBox.Text;
            candidate.Socks5Transport = transportComboBox.SelectedIndex == 1 ? "TLS" :
                transportComboBox.SelectedIndex == 0 ? "TCP" : ResultRule?.Socks5Transport;
            candidate.TlsServerName = EmptyToNull(tlsServerNameTextBox.Text);
            candidate.TlsPinnedSha256 = EmptyToNull(ConfigurationNormalizer.NormalizeFingerprint(tlsPinTextBox.Text));
            candidate.TlsAllowInvalidCertificate = allowInvalidCertificateCheckBox.Checked;
            candidate.SupportedProtocols = new List<string>();
            if (tcpCheckBox.Checked) candidate.SupportedProtocols.Add("TCP");
            if (udpCheckBox.Checked) candidate.SupportedProtocols.Add("UDP");
            candidate.SupportedAddressFamilies = new List<string>();
            if (ipv4CheckBox.Checked) candidate.SupportedAddressFamilies.Add("IPv4");
            if (ipv6CheckBox.Checked) candidate.SupportedAddressFamilies.Add("IPv6");
            return candidate;
        }

        private void ValidateInput()
        {
            if (_initializing)
                return;

            errorProvider.Clear();
            var blocking = false;
            var warnings = new List<string>();
            var infos = new List<string>();
            var host = hostTextBox.Text.Trim();
            if (host.Length == 0)
            {
                errorProvider.SetError(hostTextBox, "Enter the upstream SOCKS5 host.");
                blocking = true;
            }
            else
            {
                IPAddress address;
                if (IPAddress.TryParse(host.Trim('[', ']'), out address) && address.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    errorProvider.SetError(hostTextBox, "The current engine requires an IPv4 upstream endpoint. IPv6 literals are not supported.");
                    blocking = true;
                }
                if (host.Contains(":") || host.Contains("/") || host.Contains("\\"))
                {
                    errorProvider.SetError(hostTextBox, "Enter an IPv4 literal or hostname without a scheme or path.");
                    blocking = true;
                }
            }

            var hasUsername = !string.IsNullOrEmpty(usernameTextBox.Text);
            var hasPassword = !string.IsNullOrEmpty(passwordTextBox.Text);
            if (hasUsername != hasPassword)
            {
                var message = "Username and password must either both be entered or both be empty.";
                errorProvider.SetError(usernameTextBox, message);
                errorProvider.SetError(passwordTextBox, message);
                blocking = true;
            }

            if (!tcpCheckBox.Checked && !udpCheckBox.Checked)
            {
                errorProvider.SetError(udpCheckBox, "Select at least one traffic protocol.");
                blocking = true;
            }
            if (_unsupportedProtocols.Length > 0)
            {
                errorProvider.SetError(udpCheckBox,
                    "Unsupported protocol value(s): " + string.Join(", ", _unsupportedProtocols) +
                    ". Change a protocol checkbox to replace them with canonical values.");
                warnings.Add("Error: Unsupported protocol value(s): " + string.Join(", ", _unsupportedProtocols) + ".");
                blocking = true;
            }
            if (!ipv4CheckBox.Checked && !ipv6CheckBox.Checked)
            {
                errorProvider.SetError(ipv6CheckBox, "Select at least one destination address family.");
                blocking = true;
            }
            if (_unsupportedAddressFamilies.Length > 0)
            {
                errorProvider.SetError(ipv6CheckBox,
                    "Unsupported address-family value(s): " + string.Join(", ", _unsupportedAddressFamilies) +
                    ". Change an address-family checkbox to replace them with canonical values.");
                warnings.Add("Error: Unsupported address-family value(s): " +
                    string.Join(", ", _unsupportedAddressFamilies) + ".");
                blocking = true;
            }

            if (transportComboBox.SelectedIndex != 0 && transportComboBox.SelectedIndex != 1)
            {
                errorProvider.SetError(transportComboBox, "Choose TCP or TLS to replace the unsupported transport value.");
                warnings.Add("Error: The loaded SOCKS5 transport value is unsupported; choose TCP or TLS.");
                blocking = true;
            }

            var normalizedPin = ConfigurationNormalizer.NormalizeFingerprint(tlsPinTextBox.Text);
            if (transportComboBox.SelectedIndex == 1 && normalizedPin.Length > 0 &&
                (normalizedPin.Length != 64 || normalizedPin.Any(character => !Uri.IsHexDigit(character))))
            {
                errorProvider.SetError(tlsPinTextBox, "A certificate pin must contain exactly 64 hexadecimal SHA-256 characters.");
                blocking = true;
            }

            try
            {
                var validation = _validator.ValidateRule(BuildCandidate(), _ruleIndex);
                blocking |= validation.HasErrors;
                // Info messages go last so they cannot push warnings out of the fixed-size label.
                warnings.AddRange(validation.Issues
                    .Where(issue => issue.Severity != ValidationSeverity.Info)
                    .Select(issue => issue.Severity + ": " + issue.Message));
                infos.AddRange(validation.Issues
                    .Where(issue => issue.Severity == ValidationSeverity.Info)
                    .Select(issue => issue.Severity + ": " + issue.Message));

                var usernameLengthIssue = validation.Issues.FirstOrDefault(
                    issue => issue.Code == "AUTH_USERNAME_TOO_LONG");
                if (usernameLengthIssue != null)
                    errorProvider.SetError(usernameTextBox, usernameLengthIssue.Message);

                var passwordLengthIssue = validation.Issues.FirstOrDefault(
                    issue => issue.Code == "AUTH_PASSWORD_TOO_LONG");
                if (passwordLengthIssue != null)
                    errorProvider.SetError(passwordTextBox, passwordLengthIssue.Message);
            }
            catch (Exception)
            {
                blocking = true;
                warnings.Add("Error: Rule validation could not be completed. Review the entered values.");
            }

            if (_isDnsProxy && !enabledCheckBox.Checked)
            {
                errorProvider.SetError(enabledCheckBox, DisabledDnsProxyMessage);
                // First, so the reason OK is unavailable is not cut off by the fixed-size label.
                warnings.Insert(0, "Error: " + DisabledDnsProxyMessage);
                blocking = true;
            }

            var usesInheritance = _otherRulesUseInheritance ||
                (enabledCheckBox.Checked && includeChildrenCheckBox.Checked &&
                 applicationsListBox.Items.Count > 0);
            var catchAllOrderingWarning = CatchAllOrderingWarning(
                enabledCheckBox.Checked, catchAllCheckBox.Checked, _hasLaterRules, _hasEnabledLaterRules,
                usesInheritance);
            if (catchAllOrderingWarning != null)
                warnings.Add(catchAllOrderingWarning);
            if (catchAllCheckBox.Checked && applicationsListBox.Items.Count > 0)
            {
                // While inheritance is in use, on this rule or another enabled one, named entries are
                // not redundant: on this rule they are inheritance roots, and a direct match of a
                // named entry wins over an ancestor's includeChildren rule.
                var namedEntriesMessage = ConfigurationValidator.NamedEntriesBesideCatchAllMessage(
                    _otherRulesUseInheritance || includeChildrenCheckBox.Checked);
                if (namedEntriesMessage != null)
                    warnings.Add("Warning: " + namedEntriesMessage);
            }
            if (allowInvalidCertificateCheckBox.Checked)
                warnings.Add(string.IsNullOrWhiteSpace(normalizedPin)
                    ? "SECURITY WARNING: Normal certificate validation is disabled and no certificate pin authenticates the server."
                    : "SECURITY WARNING: Normal certificate validation is disabled; the configured certificate pin must be trusted explicitly.");

            var lines = warnings.Count == 0
                ? new List<string> { "Rule is valid. No network connection is attempted during validation." }
                : warnings;
            validationLabel.Text = string.Join(Environment.NewLine, lines.Concat(infos).Distinct());
            validationLabel.ForeColor = blocking || allowInvalidCertificateCheckBox.Checked
                ? _theme.Error
                : _theme.Text;
            okButton.Enabled = !blocking;
        }

        private void AddRunningProcessButton_Click(object sender, EventArgs e)
        {
            using (var picker = new ProcessPickerForm())
            {
                if (picker.ShowDialog(this) != DialogResult.OK)
                    return;
                AddApplications(picker.SelectedEntries);
            }
        }

        private void AddExecutableButton_Click(object sender, EventArgs e)
        {
            using (var dialog = CreateExecutableDialog())
            {
                if (dialog.ShowDialog(this) == DialogResult.OK)
                    AddApplications(dialog.FileNames.Select(Path.GetFileName));
            }
        }

        private void AddFullPathButton_Click(object sender, EventArgs e)
        {
            using (var dialog = CreateExecutableDialog())
            {
                if (dialog.ShowDialog(this) == DialogResult.OK)
                    AddApplications(dialog.FileNames);
            }
        }

        private void AddFolderButton_Click(object sender, EventArgs e)
        {
            string folder;
            try
            {
                using (var dialog = new FolderPickerDialog
                {
                    Title = "Select a folder. Every program in it and in its subfolders will match this rule."
                })
                {
                    if (dialog.ShowDialog(this) != DialogResult.OK || string.IsNullOrWhiteSpace(dialog.SelectedPath))
                        return;
                    folder = dialog.SelectedPath;
                }
            }
            catch (Exception ex)
            {
                DarkMessageBox.Show(
                    this,
                    "Windows could not open the folder dialog (0x" + ex.HResult.ToString("X8") +
                    "). Use \"Add manually\" and enter the folder as C:\\Folder\\**.",
                    "Add folder",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error);
                return;
            }

            var pattern = ApplicationMatchPattern.ToDirectoryPattern(folder);
            if (ApplicationMatchPattern.IsDriveRootDirectoryPattern(pattern))
            {
                var confirm = DarkMessageBox.Show(
                    this,
                    "The selected folder is the root of a drive, so this rule will match every program on that drive (" +
                    pattern + "). Add it anyway?",
                    "Add a whole drive",
                    MessageBoxButtons.YesNo,
                    MessageBoxIcon.Warning,
                    MessageBoxDefaultButton.Button2);
                if (confirm != DialogResult.Yes)
                    return;
            }

            AddApplications(new[] { pattern });
        }

        private void AddManualButton_Click(object sender, EventArgs e)
        {
            using (var dialog = new InputDialog("Add application match",
                "Enter an executable name, path substring, or pattern (C:\\Games\\**). Kept as typed:"))
            {
                if (dialog.ShowDialog(this) == DialogResult.OK)
                    AddApplications(new[] { dialog.Value });
            }
        }

        private void RemoveApplicationButton_Click(object sender, EventArgs e)
        {
            while (applicationsListBox.SelectedIndices.Count > 0)
                applicationsListBox.Items.RemoveAt(applicationsListBox.SelectedIndices[0]);
            ValidateInput();
        }

        private void AddApplications(IEnumerable<string> values)
        {
            foreach (var value in values.Where(value => !string.IsNullOrWhiteSpace(value)))
            {
                // '/' and '\' are the same separator to the engine, so "C:/Tools/" duplicates "C:\Tools\".
                var normalized = ApplicationMatchPattern.CanonicalizePattern(value);
                if (!applicationsListBox.Items.Cast<object>().Any(item => string.Equals(
                        ApplicationMatchPattern.CanonicalizePattern(item?.ToString()), normalized, StringComparison.OrdinalIgnoreCase)))
                    applicationsListBox.Items.Add(value);
            }
            ValidateInput();
        }

        private static OpenFileDialog CreateExecutableDialog()
        {
            return new OpenFileDialog
            {
                Title = "Select application executable",
                Filter = "Executable files (*.exe)|*.exe|All files (*.*)|*.*",
                Multiselect = true,
                CheckFileExists = true
            };
        }

        /// <summary>
        /// The editor's catch-all ordering warning, or null. An enabled catch-all is reported
        /// only when an enabled rule follows it, matching the validator's CATCH_ALL_NOT_LAST,
        /// because disabled rules are skipped at startup. A disabled catch-all shadows nothing
        /// now, but it would shadow every later rule if it were enabled again or if the
        /// configuration were run by ProxiFyre 2.7.0 or earlier, which ignore "enabled".
        /// </summary>
        internal static string CatchAllOrderingWarning(bool enabled, bool catchAll, bool hasLaterRules,
            bool hasEnabledLaterRules, bool usesInheritance = false)
        {
            if (!catchAll || !hasLaterRules)
                return null;
            if (enabled)
            {
                // The validator's wording, so the editor and the validator never disagree: with
                // includeChildren in use the engine applies the catch-all last.
                return hasEnabledLaterRules
                    ? "Warning: " + ConfigurationValidator.CatchAllNotLastMessage(usesInheritance)
                    : null;
            }
            return "Warning: " + DisabledCatchAllNotLastMessage;
        }

        /// <summary>
        /// Shown, without a severity prefix, for a disabled catch-all rule that is not last, in
        /// this editor and on the rule's row in the main window.
        /// </summary>
        internal const string DisabledCatchAllNotLastMessage =
            "This disabled catch-all rule is not last. If it is enabled again, or this configuration is run by " +
            "ProxiFyre 2.7.0 or earlier (which ignore \"enabled\"), it will shadow every later rule. Move it last " +
            "to avoid that.";

        internal const string DisabledDnsProxyMessage =
            "DNS is in Proxy mode and sends all DNS through this rule, so it must stay enabled. Select another " +
            "DNS proxy or switch DNS to Direct first.";

        private void EnabledCheckBox_CheckedChanged(object sender, EventArgs e)
        {
            if (!_initializing)
                _enabledChangedByUser = true;
            ValidateInput();
        }

        private void IncludeChildrenCheckBox_CheckedChanged(object sender, EventArgs e)
        {
            if (!_initializing)
                _includeChildrenChangedByUser = true;
            ValidateInput();
        }

        private void CatchAllCheckBox_CheckedChanged(object sender, EventArgs e)
        {
            UpdateApplicationControls();
            ValidateInput();
        }

        private void UpdateApplicationControls()
        {
            catchAllExplanationLabel.Visible = catchAllCheckBox.Checked;
        }

        private void TransportComboBox_SelectedIndexChanged(object sender, EventArgs e)
        {
            UpdateTransportControls();
            ConfirmInvalidCertificateIfNeeded();
            ValidateInput();
        }

        private void UpdateTransportControls()
        {
            var tls = transportComboBox.SelectedIndex == 1;
            tlsServerNameLabel.Enabled = tls;
            tlsServerNameTextBox.Enabled = tls;
            tlsPinLabel.Enabled = tls;
            tlsPinTextBox.Enabled = tls;
            allowInvalidCertificateCheckBox.Enabled = tls;
            tlsWarningLabel.Enabled = tls;
        }

        private void AllowInvalidCertificateCheckBox_CheckedChanged(object sender, EventArgs e)
        {
            if (!_initializing && !allowInvalidCertificateCheckBox.Checked)
                _confirmedInvalidCertificate = false;
            ConfirmInvalidCertificateIfNeeded();
            ValidateInput();
        }

        private void ConfirmInvalidCertificateIfNeeded()
        {
            if (_initializing || !InvalidCertificateConfirmationPolicy.RequiresConfirmation(
                    transportComboBox.SelectedIndex == 1,
                    allowInvalidCertificateCheckBox.Checked,
                    _confirmedInvalidCertificate))
                return;

            var result = DarkMessageBox.Show(this,
                "Allowing invalid certificates disables normal certificate chain and hostname validation. " +
                "Without a SHA-256 certificate pin, the upstream server is not authenticated.\r\n\r\n" +
                "Enable this unsafe option?",
                "Security warning", MessageBoxButtons.YesNo, MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2);
            if (result != DialogResult.Yes)
            {
                _initializing = true;
                try
                {
                    allowInvalidCertificateCheckBox.Checked = false;
                }
                finally
                {
                    _initializing = false;
                }
                _confirmedInvalidCertificate = false;
            }
            else
            {
                _confirmedInvalidCertificate = true;
            }
        }

        private void ShowPasswordCheckBox_CheckedChanged(object sender, EventArgs e)
        {
            passwordTextBox.UseSystemPasswordChar = !showPasswordCheckBox.Checked;
        }

        private void FieldChanged(object sender, EventArgs e)
        {
            ValidateInput();
        }

        private void ProtocolSelectionChanged(object sender, EventArgs e)
        {
            if (!_initializing)
                _unsupportedProtocols = new string[0];
            ValidateInput();
        }

        private void AddressFamilySelectionChanged(object sender, EventArgs e)
        {
            if (!_initializing)
                _unsupportedAddressFamilies = new string[0];
            ValidateInput();
        }

        private void TlsPinTextBox_Leave(object sender, EventArgs e)
        {
            if (!string.IsNullOrWhiteSpace(tlsPinTextBox.Text))
                tlsPinTextBox.Text = ConfigurationNormalizer.NormalizeFingerprint(tlsPinTextBox.Text);
            ValidateInput();
        }

        private void ApplicationsListBox_DoubleClick(object sender, EventArgs e)
        {
            // A double-click below the last entry is not on the selected one.
            var index = applicationsListBox.SelectedIndex;
            if (index >= 0 && applicationsListBox.GetItemRectangle(index).Contains(
                    applicationsListBox.PointToClient(MousePosition)))
                EditApplication(index);
        }

        private void ApplicationsListBox_KeyDown(object sender, KeyEventArgs e)
        {
            // With several entries selected it is not clear which one is meant.
            if (e.KeyData != Keys.F2 || applicationsListBox.SelectedIndices.Count != 1)
                return;
            EditApplication(applicationsListBox.SelectedIndex);
            e.Handled = true;
        }

        private void EditApplication(int index)
        {
            var applications = applicationsListBox.Items.Cast<object>().Select(item => item?.ToString()).ToList();
            var currentValue = applications[index] ?? string.Empty;
            using (var dialog = new InputDialog("Edit application match",
                "Edit the executable name, path substring, or pattern (C:\\Games\\**). Kept as typed:", currentValue,
                value => InputDialog.RepeatsAnotherEntry(applications, index, value)
                    ? "An equivalent application match already exists in this rule."
                    : null))
            {
                if (dialog.ShowDialog(this) != DialogResult.OK)
                    return;

                var updated = dialog.Value;
                if (string.IsNullOrWhiteSpace(updated) ||
                    string.Equals(currentValue, updated, StringComparison.Ordinal))
                    return;

                ReplaceApplication(index, updated);
                ValidateInput();
            }
        }

        private void ReplaceApplication(int index, string value)
        {
            // Not Items[index] = value: ListBox compares the texts ignoring case and keeps
            // showing the old one when only the case of letters changed.
            applicationsListBox.BeginUpdate();
            try
            {
                applicationsListBox.Items.RemoveAt(index);
                applicationsListBox.Items.Insert(index, value);
                applicationsListBox.SelectedIndex = index;
            }
            finally
            {
                applicationsListBox.EndUpdate();
            }
        }

        private void ApplicationsListBox_SelectedIndexChanged(object sender, EventArgs e)
        {
            removeApplicationButton.Enabled = applicationsListBox.SelectedIndices.Count > 0;
        }

        private void OkButton_Click(object sender, EventArgs e)
        {
            ValidateInput();
            if (!okButton.Enabled)
                return;
            ResultRule = BuildCandidate();
            DialogResult = DialogResult.OK;
            Close();
        }

        private static void ParseEndpoint(string endpoint, out string host, out decimal port)
        {
            host = string.Empty;
            port = 1080;
            var value = (endpoint ?? string.Empty).Trim();
            if (value.StartsWith("[", StringComparison.Ordinal))
            {
                var endBracket = value.IndexOf(']');
                if (endBracket > 0)
                {
                    host = value.Substring(1, endBracket - 1);
                    int parsedPort;
                    if (endBracket + 2 < value.Length && value[endBracket + 1] == ':' &&
                        int.TryParse(value.Substring(endBracket + 2), out parsedPort) && parsedPort >= 1 && parsedPort <= 65535)
                        port = parsedPort;
                    return;
                }
            }

            var separator = value.LastIndexOf(':');
            int candidatePort;
            if (separator > 0 && int.TryParse(value.Substring(separator + 1), out candidatePort) &&
                candidatePort >= 1 && candidatePort <= 65535)
            {
                host = value.Substring(0, separator);
                port = candidatePort;
            }
            else
            {
                host = value;
            }
        }

        private static string EmptyToNull(string value)
        {
            return string.IsNullOrWhiteSpace(value) ? null : value.Trim();
        }
    }
}
