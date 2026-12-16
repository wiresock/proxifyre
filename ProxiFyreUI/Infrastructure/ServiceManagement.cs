using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Collections.Generic;
using System.IO;
using Microsoft.Win32.SafeHandles;
using ProxiFyre.Configuration;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace ProxiFyreUI.Infrastructure
{
    public enum ProxiFyreServiceState
    {
        NotInstalled,
        Stopped,
        StartPending,
        Running,
        StopPending,
        Paused,
        PausePending,
        ContinuePending,
        Unknown,
        Error,
        DeletionPending
    }

    public enum ServiceOperationFailureKind
    {
        None,
        General,
        TimedOut,
        DependencyUnavailable,
        StartupFailed
    }

    public enum ServiceStartupObservation
    {
        Pending,
        Running,
        Failed
    }

    public static class ServiceStartupStateClassifier
    {
        public static ServiceStartupObservation Classify(ProxiFyreServiceState state)
        {
            if (state == ProxiFyreServiceState.Running)
                return ServiceStartupObservation.Running;
            return state == ProxiFyreServiceState.StartPending
                ? ServiceStartupObservation.Pending
                : ServiceStartupObservation.Failed;
        }
    }

    public static class ServiceStartupCompletionEvaluator
    {
        public static ServiceOperationResult Evaluate(ServiceStatusInfo finalStatus)
        {
            if (finalStatus != null && finalStatus.IsRunning)
            {
                return ServiceOperationResult.Completed(finalStatus,
                    "The ProxiFyre service is running.", confirmsConfigurationReloaded: true);
            }

            var status = finalStatus ?? new ServiceStatusInfo(ProxiFyreServiceState.Error,
                "The final service state could not be read.");
            return ServiceOperationResult.Failed(status,
                "The service reached Running, but its final Running state could not be confirmed. " +
                "Review the recent engine logs for the underlying error.",
                null, null, false, ServiceOperationFailureKind.StartupFailed);
        }
    }

    public static class ServiceStopCompletionEvaluator
    {
        public static ServiceOperationResult Evaluate(ServiceStatusInfo finalStatus)
        {
            var status = finalStatus ?? new ServiceStatusInfo(ProxiFyreServiceState.Error,
                "The final service state could not be read.");
            if (status.State == ProxiFyreServiceState.Stopped)
            {
                return ServiceOperationResult.Completed(status,
                    "The ProxiFyre service is stopped.");
            }
            if (status.State == ProxiFyreServiceState.NotInstalled)
            {
                return ServiceOperationResult.Completed(status,
                    "The ProxiFyre service is no longer installed.");
            }

            return ServiceOperationResult.Failed(status,
                "The service reached Stopped, but its final stopped state could not be confirmed.");
        }
    }

    public static class ServiceOperationBudget
    {
        public static TimeSpan Remaining(TimeSpan timeout, TimeSpan elapsed)
        {
            if (timeout <= TimeSpan.Zero || elapsed >= timeout)
                return TimeSpan.Zero;
            return timeout - elapsed;
        }
    }

    public enum ServicePreLaunchDecision
    {
        Allowed,
        TimedOut,
        GuardRejected
    }

    /// <summary>
    /// Makes the final mutation decision against one shared operation clock. The second deadline
    /// check is intentional: registry/SCM identity verification can itself consume the budget.
    /// </summary>
    public static class ServicePreLaunchPolicy
    {
        public static ServicePreLaunchDecision Evaluate(TimeSpan timeout,
            Func<TimeSpan> elapsedProvider, Func<bool> registrationGuard)
        {
            if (elapsedProvider == null)
                throw new ArgumentNullException(nameof(elapsedProvider));
            if (ServiceOperationBudget.Remaining(timeout, elapsedProvider()) <= TimeSpan.Zero)
                return ServicePreLaunchDecision.TimedOut;

            if (registrationGuard != null)
            {
                try
                {
                    if (!registrationGuard())
                        return ServicePreLaunchDecision.GuardRejected;
                }
                catch
                {
                    return ServicePreLaunchDecision.GuardRejected;
                }
            }

            return ServiceOperationBudget.Remaining(timeout, elapsedProvider()) > TimeSpan.Zero
                ? ServicePreLaunchDecision.Allowed
                : ServicePreLaunchDecision.TimedOut;
        }
    }

    public static class ServiceUninstallCompletionEvaluator
    {
        public static ServiceOperationResult Evaluate(ServiceStatusInfo finalStatus,
            string details, int exitCode)
        {
            var status = finalStatus ?? new ServiceStatusInfo(ProxiFyreServiceState.Error,
                "The final service state could not be read.");
            if (exitCode != 0)
            {
                return ServiceOperationResult.Failed(status,
                    "The service uninstall command failed.", details, exitCode);
            }

            if (status.State == ProxiFyreServiceState.NotInstalled)
            {
                return ServiceOperationResult.Completed(status,
                    "The ProxiFyre service was uninstalled. Configuration and logs were preserved.",
                    details, exitCode);
            }

            if (status.State == ProxiFyreServiceState.DeletionPending)
            {
                return ServiceOperationResult.Completed(status,
                    "The ProxiFyre service is marked for deletion. Windows will finish removing it " +
                    "after open service-management handles close. Configuration and logs were preserved.",
                    details, exitCode);
            }

            // DeleteService succeeds before SCM necessarily removes the service record. If a
            // different process still owns an open service handle, a stopped record may remain
            // queryable until that handle closes even though the uninstall command succeeded.
            if (status.State == ProxiFyreServiceState.Stopped)
            {
                return ServiceOperationResult.Completed(status,
                    "The uninstall command succeeded, but Windows is still completing service removal. " +
                    "Close other service-management tools if the stopped service remains visible. " +
                    "Configuration and logs were preserved.", details, exitCode);
            }

            return ServiceOperationResult.Failed(status,
                "The service uninstall command completed, but Windows did not confirm that the " +
                "service was removed or pending deletion.", details, exitCode);
        }
    }

    public static class ServiceOperationFailureClassifier
    {
        public static ServiceOperationFailureKind Classify(Exception exception)
        {
            var native = exception as Win32Exception ?? exception?.InnerException as Win32Exception;
            return native != null && (native.NativeErrorCode == 1068 || native.NativeErrorCode == 1075)
                ? ServiceOperationFailureKind.DependencyUnavailable
                : ServiceOperationFailureKind.General;
        }

        public static bool IsEngineStartupFailure(ServiceOperationResult result)
        {
            if (result == null)
                return false;
            if (result.FailureKind == ServiceOperationFailureKind.StartupFailed)
                return true;

            // A timeout is an engine-start failure only while SCM still reports the start
            // transition. Restart can also time out while stopping or before Start begins.
            return result.FailureKind == ServiceOperationFailureKind.TimedOut &&
                   result.Status?.State == ProxiFyreServiceState.StartPending;
        }
    }

    /// <summary>
    /// The Windows service startup type of ProxiFyreService as SCM reports it. Only Manual,
    /// Automatic, and Automatic (Delayed Start) can be selected in the GUI; Disabled and the
    /// driver-only Boot/System types are displayed but never written by ProxiFyreUI.
    /// </summary>
    public enum ProxiFyreServiceStartType
    {
        Unknown,
        Manual,
        Automatic,
        AutomaticDelayed,
        Disabled,
        Other
    }

    public static class ServiceStartTypeMapper
    {
        public const uint ServiceBootStart = 0x00000000;
        public const uint ServiceSystemStart = 0x00000001;
        public const uint ServiceAutoStart = 0x00000002;
        public const uint ServiceDemandStart = 0x00000003;
        public const uint ServiceDisabled = 0x00000004;

        /// <summary>
        /// Maps QUERY_SERVICE_CONFIG.dwStartType and SERVICE_DELAYED_AUTO_START_INFO. Windows
        /// ignores the delayed flag unless the service is auto-start, so it is ignored here too.
        /// </summary>
        public static ProxiFyreServiceStartType FromNative(uint nativeStartType,
            bool delayedAutoStart)
        {
            switch (nativeStartType)
            {
                case ServiceAutoStart:
                    return delayedAutoStart
                        ? ProxiFyreServiceStartType.AutomaticDelayed
                        : ProxiFyreServiceStartType.Automatic;
                case ServiceDemandStart:
                    return ProxiFyreServiceStartType.Manual;
                case ServiceDisabled:
                    return ProxiFyreServiceStartType.Disabled;
                case ServiceBootStart:
                case ServiceSystemStart:
                    return ProxiFyreServiceStartType.Other;
                default:
                    return ProxiFyreServiceStartType.Unknown;
            }
        }

        /// <summary>
        /// Returns the native start type and delayed-auto-start flag for a selectable startup
        /// type. The delayed flag is always explicit so switching away from Automatic (Delayed
        /// Start) clears it.
        /// </summary>
        public static void ToNative(ProxiFyreServiceStartType startType,
            out uint nativeStartType, out bool delayedAutoStart)
        {
            switch (startType)
            {
                case ProxiFyreServiceStartType.Manual:
                    nativeStartType = ServiceDemandStart;
                    delayedAutoStart = false;
                    return;
                case ProxiFyreServiceStartType.Automatic:
                    nativeStartType = ServiceAutoStart;
                    delayedAutoStart = false;
                    return;
                case ProxiFyreServiceStartType.AutomaticDelayed:
                    nativeStartType = ServiceAutoStart;
                    delayedAutoStart = true;
                    return;
                default:
                    throw new ArgumentOutOfRangeException(nameof(startType), startType,
                        "ProxiFyreUI can set only Manual, Automatic, or Automatic (Delayed Start).");
            }
        }

        public static string ToDisplayString(ProxiFyreServiceStartType startType)
        {
            switch (startType)
            {
                case ProxiFyreServiceStartType.Manual: return "Manual";
                case ProxiFyreServiceStartType.Automatic: return "Automatic";
                case ProxiFyreServiceStartType.AutomaticDelayed: return "Automatic (Delayed Start)";
                case ProxiFyreServiceStartType.Disabled: return "Disabled";
                case ProxiFyreServiceStartType.Other: return "Other";
                default: return "Unknown";
            }
        }
    }

    public static class ServiceStartTypePolicy
    {
        public static bool IsSelectable(ProxiFyreServiceStartType startType)
        {
            return startType == ProxiFyreServiceStartType.Manual ||
                   startType == ProxiFyreServiceStartType.Automatic ||
                   startType == ProxiFyreServiceStartType.AutomaticDelayed;
        }

        /// <summary>
        /// Automatic start makes Windows launch the registered LocalSystem executable at every
        /// boot without a further administrator action, so it is gated like Start: the
        /// registered engine must be the verified, protected payload. Manual only narrows when
        /// the service can run and therefore needs no payload verification.
        /// </summary>
        public static bool RequiresVerifiedEngine(ProxiFyreServiceStartType startType)
        {
            return startType == ProxiFyreServiceStartType.Automatic ||
                   startType == ProxiFyreServiceStartType.AutomaticDelayed;
        }

        /// <summary>
        /// A Disabled (or Boot/System) startup type was chosen outside ProxiFyre, for example by
        /// an administrator or policy, so replacing it needs an explicit confirmation.
        /// </summary>
        public static bool RequiresConfirmationToReplace(ProxiFyreServiceStartType current)
        {
            return current == ProxiFyreServiceStartType.Disabled ||
                   current == ProxiFyreServiceStartType.Other;
        }
    }

    /// <summary>The native SCM calls needed to change the startup type of one open service.</summary>
    public interface IServiceStartConfigurationApi
    {
        /// <summary>ChangeServiceConfig with SERVICE_NO_CHANGE for everything except the start type.</summary>
        void ChangeStartType(uint nativeStartType);

        /// <summary>ChangeServiceConfig2 with SERVICE_CONFIG_DELAYED_AUTO_START_INFO.</summary>
        void ChangeDelayedAutoStart(bool delayedAutoStart);
    }

    public static class ServiceStartTypeWriter
    {
        /// <summary>
        /// Writes the start type first and the delayed flag second. Windows rejects the delayed
        /// flag on a service that is not auto-start, so the reverse order would fail when
        /// switching from Manual to Automatic (Delayed Start).
        /// </summary>
        public static void Apply(IServiceStartConfigurationApi api,
            ProxiFyreServiceStartType startType)
        {
            if (api == null)
                throw new ArgumentNullException(nameof(api));
            uint nativeStartType;
            bool delayedAutoStart;
            ServiceStartTypeMapper.ToNative(startType, out nativeStartType, out delayedAutoStart);
            api.ChangeStartType(nativeStartType);
            try
            {
                api.ChangeDelayedAutoStart(delayedAutoStart);
            }
            catch (Exception ex) when (!(ex is ServiceStartTypePartialChangeException))
            {
                // The start type is already written. Report that separately so the caller
                // does not claim that nothing changed.
                throw new ServiceStartTypePartialChangeException(startType, ex);
            }
        }
    }

    /// <summary>
    /// The start type was written, but the following delayed-auto-start change failed, so
    /// Windows may now report a different startup type from the one requested (for example
    /// Automatic instead of Automatic (Delayed Start)).
    /// </summary>
    public sealed class ServiceStartTypePartialChangeException : InvalidOperationException
    {
        public ServiceStartTypePartialChangeException(ProxiFyreServiceStartType requested,
            Exception innerException)
            : base("The service start type was changed, but its delayed-start setting could not be " +
                   (requested == ProxiFyreServiceStartType.AutomaticDelayed ? "set" : "cleared") +
                   ". " + (innerException?.Message ?? string.Empty), innerException)
        {
            Requested = requested;
        }

        public ProxiFyreServiceStartType Requested { get; }
    }

    public static class ServiceStartTypeChangeEvaluator
    {
        public static ServiceOperationResult Evaluate(ProxiFyreServiceStartType requested,
            ServiceStatusInfo finalStatus)
        {
            var status = finalStatus ?? new ServiceStatusInfo(ProxiFyreServiceState.Error,
                "The final service state could not be read.");
            if (status.IsInstalled && status.StartType == requested)
            {
                return ServiceOperationResult.Completed(status,
                    "The ProxiFyre service startup type is now " +
                    ServiceStartTypeMapper.ToDisplayString(requested) +
                    ". The service was not started or stopped.");
            }

            return ServiceOperationResult.Failed(status,
                "Windows accepted the startup type change, but the service now reports " +
                ServiceStartTypeMapper.ToDisplayString(status.StartType) + " instead of " +
                ServiceStartTypeMapper.ToDisplayString(requested) + ".");
        }

        /// <summary>
        /// Evaluates a change whose start type was written but whose delayed-start update
        /// failed. The message states what Windows reports now instead of claiming that
        /// nothing changed.
        /// </summary>
        public static ServiceOperationResult EvaluatePartial(ProxiFyreServiceStartType requested,
            ServiceStatusInfo finalStatus, Exception failure)
        {
            var status = finalStatus ?? new ServiceStatusInfo(ProxiFyreServiceState.Error,
                "The final service state could not be read.");
            var reason = (failure?.InnerException ?? failure)?.Message;
            var details = failure?.ToString();
            if (status.IsInstalled && status.StartType == requested)
            {
                var explanation = requested == ProxiFyreServiceStartType.Manual
                    // Manual with a stale delayed flag: Windows ignores the flag unless the
                    // service is auto-start, so the requested startup type is in effect.
                    ? ". Windows did not clear the old delayed-start setting, which has no effect " +
                      "while the service is not Automatic."
                    // Automatic or Automatic (Delayed Start): the reported type already includes
                    // the delayed-start setting, so the requested type is in effect as reported.
                    : ". Although Windows reported an error while updating the delayed-start " +
                      "setting, the requested startup type is in effect.";
                return ServiceOperationResult.Completed(status,
                    "The ProxiFyre service startup type is now " +
                    ServiceStartTypeMapper.ToDisplayString(requested) +
                    explanation + " The service was not started or stopped.",
                    details);
            }

            var now = status.IsInstalled && status.StartType != ProxiFyreServiceStartType.Unknown
                ? "The service is now " + ServiceStartTypeMapper.ToDisplayString(status.StartType) + "."
                : "The current startup type could not be read; check it in services.msc.";
            return ServiceOperationResult.Failed(status,
                "The startup type was only partly changed to " +
                ServiceStartTypeMapper.ToDisplayString(requested) +
                ": Windows changed the start type but not the delayed-start setting. " + now +
                (string.IsNullOrWhiteSpace(reason) ? string.Empty : " " + reason.TrimEnd().TrimEnd('.') + ".") +
                " The service was not started or stopped.", details);
        }

        /// <summary>
        /// Returns a failure when SCM no longer reports the startup type the user saw (and,
        /// for Disabled, confirmed replacing); otherwise null.
        /// </summary>
        public static ServiceOperationResult CheckExpectedCurrent(
            ProxiFyreServiceStartType expectedCurrent, ServiceStatusInfo status)
        {
            if (status != null && status.StartType == expectedCurrent)
                return null;
            var reported = status == null
                ? ProxiFyreServiceStartType.Unknown
                : status.StartType;
            if (reported == ProxiFyreServiceStartType.Unknown)
            {
                return ServiceOperationResult.Failed(status ?? new ServiceStatusInfo(
                        ProxiFyreServiceState.Error, "The service state could not be read."),
                    "The current service startup type could not be verified before the change. " +
                    "No change was made; try again.");
            }
            return ServiceOperationResult.Failed(status ?? new ServiceStatusInfo(
                    ProxiFyreServiceState.Error, "The service state could not be read."),
                "The service startup type changed from " +
                ServiceStartTypeMapper.ToDisplayString(expectedCurrent) + " to " +
                ServiceStartTypeMapper.ToDisplayString(reported) +
                " outside ProxiFyreUI before the change could be applied. No change was made; " +
                "review the current startup type and try again.");
        }
    }

    /// <summary>One entry of the startup type selector. Display-only entries show a current
    /// state that ProxiFyreUI does not offer, such as Disabled.</summary>
    public sealed class ServiceStartTypeOption : IEquatable<ServiceStartTypeOption>
    {
        public static readonly ServiceStartTypeOption Manual =
            new ServiceStartTypeOption(ProxiFyreServiceStartType.Manual, "Manual", true);
        public static readonly ServiceStartTypeOption Automatic =
            new ServiceStartTypeOption(ProxiFyreServiceStartType.Automatic, "Automatic", true);
        public static readonly ServiceStartTypeOption AutomaticDelayed =
            new ServiceStartTypeOption(ProxiFyreServiceStartType.AutomaticDelayed,
                "Automatic (Delayed Start)", true);

        public ServiceStartTypeOption(ProxiFyreServiceStartType startType, string text,
            bool isSelectable)
        {
            if (isSelectable && !ServiceStartTypePolicy.IsSelectable(startType))
                throw new ArgumentOutOfRangeException(nameof(startType), startType,
                    "Only Manual, Automatic, and Automatic (Delayed Start) can be selectable.");
            StartType = startType;
            Text = text ?? string.Empty;
            IsSelectable = isSelectable;
        }

        public ProxiFyreServiceStartType StartType { get; }
        public string Text { get; }
        public bool IsSelectable { get; }

        public static ServiceStartTypeOption ForSelectable(ProxiFyreServiceStartType startType)
        {
            switch (startType)
            {
                case ProxiFyreServiceStartType.Manual: return Manual;
                case ProxiFyreServiceStartType.Automatic: return Automatic;
                case ProxiFyreServiceStartType.AutomaticDelayed: return AutomaticDelayed;
                default: return null;
            }
        }

        public bool Equals(ServiceStartTypeOption other)
        {
            return other != null && other.StartType == StartType &&
                   other.IsSelectable == IsSelectable &&
                   string.Equals(other.Text, Text, StringComparison.Ordinal);
        }

        public override bool Equals(object obj) => Equals(obj as ServiceStartTypeOption);

        public override int GetHashCode()
        {
            unchecked
            {
                return ((int)StartType * 397) ^ (IsSelectable ? 1 : 0) ^
                       StringComparer.Ordinal.GetHashCode(Text);
            }
        }

        public override string ToString() => Text;
    }

    public sealed class ServiceStartTypeView
    {
        public ServiceStartTypeView(bool canChange, ServiceStartTypeOption current,
            IReadOnlyList<ServiceStartTypeOption> options, string note)
        {
            CanChange = canChange;
            Current = current;
            Options = options;
            Note = note;
        }

        /// <summary>Whether the selector may be used at all (ignoring busy state).</summary>
        public bool CanChange { get; }

        /// <summary>The entry that represents the state SCM reports now.</summary>
        public ServiceStartTypeOption Current { get; }

        /// <summary>Selectable entries, preceded by the current entry when it is display-only.</summary>
        public IReadOnlyList<ServiceStartTypeOption> Options { get; }

        public string Note { get; }
    }

    /// <summary>Decides what the GUI startup type selector shows for a service status.</summary>
    public static class ServiceStartTypeSelectionEvaluator
    {
        public const string DefaultNote =
            "Applies immediately to the Windows service and does not start or stop it. " +
            "ProxiFyre upgrades and repairs keep this setting.";

        private static readonly IReadOnlyList<ServiceStartTypeOption> Selectable =
            Array.AsReadOnly(new[]
            {
                ServiceStartTypeOption.Manual,
                ServiceStartTypeOption.Automatic,
                ServiceStartTypeOption.AutomaticDelayed
            });

        public static ServiceStartTypeView Evaluate(ServiceStatusInfo status)
        {
            status = status ?? new ServiceStatusInfo(ProxiFyreServiceState.Unknown);
            if (!status.IsInstallationKnown)
            {
                return DisplayOnly(ProxiFyreServiceStartType.Unknown, "Unknown",
                    "The startup type is unavailable because the service state could not be read.");
            }
            if (!status.IsInstalled)
            {
                return DisplayOnly(ProxiFyreServiceStartType.Unknown, "Not installed",
                    "Install the service to choose its startup type.");
            }
            if (status.State == ProxiFyreServiceState.DeletionPending)
            {
                return DisplayOnly(ProxiFyreServiceStartType.Unknown, "Deletion pending",
                    "The service is marked for deletion; its startup type cannot be changed.");
            }

            var selectable = ServiceStartTypeOption.ForSelectable(status.StartType);
            if (selectable != null)
                return new ServiceStartTypeView(true, selectable, Selectable, DefaultNote);

            if (status.StartType == ProxiFyreServiceStartType.Disabled ||
                status.StartType == ProxiFyreServiceStartType.Other)
            {
                var current = new ServiceStartTypeOption(status.StartType,
                    ServiceStartTypeMapper.ToDisplayString(status.StartType) +
                    " (set outside ProxiFyre)", false);
                return new ServiceStartTypeView(true, current, WithCurrent(current),
                    "The startup type was set outside ProxiFyre and is left unchanged. To change it, " +
                    "choose another startup type and click Apply; you are asked to confirm first.");
            }

            return DisplayOnly(ProxiFyreServiceStartType.Unknown, "Unknown",
                "The current startup type could not be read. It is checked again automatically.");
        }

        /// <summary>
        /// True when only the startup type read failed for an installed service that previously
        /// showed a known type. The GUI then keeps the selector items and any unapplied
        /// selection (while disabling Apply) instead of resetting them to Unknown.
        /// </summary>
        public static bool ShouldPreserveSelection(ServiceStatusInfo status,
            ServiceStartTypeOption shown)
        {
            return status != null && status.HasConcreteInstalledState &&
                   status.StartType == ProxiFyreServiceStartType.Unknown &&
                   shown != null && shown.StartType != ProxiFyreServiceStartType.Unknown;
        }

        public static bool CanApply(ServiceStatusInfo status, ServiceStartTypeOption selected)
        {
            if (selected == null || !selected.IsSelectable)
                return false;
            var view = Evaluate(status);
            return view.CanChange && selected.StartType != status.StartType;
        }

        private static ServiceStartTypeView DisplayOnly(ProxiFyreServiceStartType startType,
            string text, string note)
        {
            var current = new ServiceStartTypeOption(startType, text, false);
            return new ServiceStartTypeView(false, current, new[] { current }, note);
        }

        private static IReadOnlyList<ServiceStartTypeOption> WithCurrent(
            ServiceStartTypeOption current)
        {
            var options = new List<ServiceStartTypeOption>(Selectable.Count + 1) { current };
            options.AddRange(Selectable);
            return options.AsReadOnly();
        }
    }

    /// <summary>What Apply does with the startup type after it re-reads SCM.</summary>
    public enum ServiceStartTypeApplyAction
    {
        /// <summary>Write the selected startup type.</summary>
        Apply,
        /// <summary>Ask before replacing Disabled or another type set outside ProxiFyre.</summary>
        ConfirmOutsideType,
        /// <summary>SCM already reports the selected startup type.</summary>
        AlreadySelected,
        /// <summary>SCM reports a startup type other than the one the window showed.</summary>
        ChangedOutside,
        /// <summary>The current startup type could not be read.</summary>
        CurrentUnreadable,
        /// <summary>The service is not installed.</summary>
        NotInstalled,
        /// <summary>The service is marked for deletion.</summary>
        DeletionPending
    }

    public sealed class ServiceStartTypeApplyDecision
    {
        public ServiceStartTypeApplyDecision(ServiceStartTypeApplyAction action,
            ProxiFyreServiceStartType expectedCurrentStartType, string message)
        {
            Action = action;
            ExpectedCurrentStartType = expectedCurrentStartType;
            Message = message;
        }

        public ServiceStartTypeApplyAction Action { get; }

        /// <summary>
        /// The startup type the window showed the user; passed to the controller so it refuses
        /// the change if SCM reports anything else before the write.
        /// </summary>
        public ProxiFyreServiceStartType ExpectedCurrentStartType { get; }

        /// <summary>The message for actions that make no change; otherwise null.</summary>
        public string Message { get; }

        public bool WritesStartType => Action == ServiceStartTypeApplyAction.Apply ||
                                       Action == ServiceStartTypeApplyAction.ConfirmOutsideType;
    }

    /// <summary>
    /// Decides what clicking Apply does. The comparison uses the startup type the window
    /// showed the user, not the fresh read, so a change made elsewhere after the user chose
    /// (for example Manual changed to Disabled) is reported for review instead of being
    /// treated as the value the user saw and confirmed.
    /// </summary>
    public static class ServiceStartTypeApplyEvaluator
    {
        /// <summary>
        /// Returns the startup type the selector last displayed from SCM. When the window has
        /// not recorded it (for example, the refresh after the previous Apply was skipped
        /// because another refresh was running), it is derived from the status the selector
        /// was last updated from.
        /// </summary>
        public static ProxiFyreServiceStartType GetShownStartType(ServiceStartTypeOption shown,
            ServiceStatusInfo displayedStatus)
        {
            if (shown != null)
                return shown.StartType;
            return ServiceStartTypeSelectionEvaluator.Evaluate(displayedStatus).Current.StartType;
        }

        public static ServiceStartTypeApplyDecision Evaluate(ProxiFyreServiceStartType shownStartType,
            ServiceStatusInfo freshStatus, ProxiFyreServiceStartType requested)
        {
            var fresh = freshStatus ?? new ServiceStatusInfo(ProxiFyreServiceState.Unknown);
            if (!fresh.IsInstalled)
            {
                return new ServiceStartTypeApplyDecision(ServiceStartTypeApplyAction.NotInstalled,
                    shownStartType,
                    "The ProxiFyre service is not installed. Install it before choosing its startup type.");
            }
            if (fresh.State == ProxiFyreServiceState.DeletionPending)
            {
                return new ServiceStartTypeApplyDecision(ServiceStartTypeApplyAction.DeletionPending,
                    shownStartType,
                    "The ProxiFyre service is marked for deletion; its startup type cannot be changed.");
            }

            if (shownStartType == ProxiFyreServiceStartType.Unknown)
            {
                // The window did not show a known startup type, so there is nothing the user
                // could have reviewed. Never write in that case.
                return new ServiceStartTypeApplyDecision(ServiceStartTypeApplyAction.CurrentUnreadable,
                    shownStartType,
                    "The current startup type of the ProxiFyre service could not be read. No change was made.");
            }

            if (fresh.StartType != shownStartType)
            {
                var changed = ServiceStartTypeChangeEvaluator.CheckExpectedCurrent(shownStartType, fresh);
                return new ServiceStartTypeApplyDecision(
                    fresh.StartType == ProxiFyreServiceStartType.Unknown
                        ? ServiceStartTypeApplyAction.CurrentUnreadable
                        : ServiceStartTypeApplyAction.ChangedOutside,
                    shownStartType, changed.Message);
            }

            if (fresh.StartType == requested)
            {
                return new ServiceStartTypeApplyDecision(ServiceStartTypeApplyAction.AlreadySelected,
                    shownStartType,
                    "The ProxiFyre service startup type is already " +
                    ServiceStartTypeMapper.ToDisplayString(requested) + ".");
            }

            return new ServiceStartTypeApplyDecision(
                ServiceStartTypePolicy.RequiresConfirmationToReplace(shownStartType)
                    ? ServiceStartTypeApplyAction.ConfirmOutsideType
                    : ServiceStartTypeApplyAction.Apply,
                shownStartType, null);
        }
    }

    public sealed class ServiceStatusInfo
    {
        public ServiceStatusInfo(ProxiFyreServiceState state, string error = null,
            ProxiFyreServiceStartType startType = ProxiFyreServiceStartType.Unknown)
        {
            State = state;
            Error = error;
            StartType = startType;
        }

        public ProxiFyreServiceState State { get; }
        public string Error { get; }

        /// <summary>The SCM startup type; Unknown when not installed or when it could not be read.</summary>
        public ProxiFyreServiceStartType StartType { get; }
        public bool IsInstallationKnown => State != ProxiFyreServiceState.Error &&
                                           State != ProxiFyreServiceState.Unknown;
        public bool IsInstalled => IsInstallationKnown && State != ProxiFyreServiceState.NotInstalled;
        public bool HasConcreteInstalledState => IsInstalled &&
                                                 State != ProxiFyreServiceState.DeletionPending;
        public bool IsRunning => State == ProxiFyreServiceState.Running;

        public override string ToString()
        {
            switch (State)
            {
                case ProxiFyreServiceState.NotInstalled: return "Not installed";
                case ProxiFyreServiceState.Stopped: return "Stopped";
                case ProxiFyreServiceState.StartPending: return "Start pending";
                case ProxiFyreServiceState.Running: return "Running";
                case ProxiFyreServiceState.StopPending: return "Stop pending";
                case ProxiFyreServiceState.Paused: return "Paused";
                case ProxiFyreServiceState.PausePending: return "Pause pending";
                case ProxiFyreServiceState.ContinuePending: return "Continue pending";
                case ProxiFyreServiceState.DeletionPending: return "Deletion pending";
                case ProxiFyreServiceState.Error: return "Error";
                default: return "Unknown";
            }
        }
    }

    public sealed class ServiceOperationResult
    {
        private ServiceOperationResult(bool success, ServiceStatusInfo status, string message,
            string details, int? exitCode, bool timedOut, ServiceOperationFailureKind failureKind,
            bool confirmsConfigurationReloaded)
        {
            Success = success;
            Status = status;
            Message = message;
            Details = details;
            ExitCode = exitCode;
            TimedOut = timedOut;
            FailureKind = failureKind;
            ConfirmsConfigurationReloaded = confirmsConfigurationReloaded;
        }

        public bool Success { get; }
        public ServiceStatusInfo Status { get; }
        public string Message { get; }
        public string Details { get; }
        public int? ExitCode { get; }
        public bool TimedOut { get; }
        public ServiceOperationFailureKind FailureKind { get; }
        public bool ConfirmsConfigurationReloaded { get; }

        public static ServiceOperationResult Completed(ServiceStatusInfo status, string message,
            string details = null, int? exitCode = null,
            bool confirmsConfigurationReloaded = false)
        {
            return new ServiceOperationResult(true, status, message, details, exitCode, false,
                ServiceOperationFailureKind.None, confirmsConfigurationReloaded);
        }

        public static ServiceOperationResult Failed(ServiceStatusInfo status, string message,
            string details = null, int? exitCode = null, bool timedOut = false,
            ServiceOperationFailureKind failureKind = ServiceOperationFailureKind.General)
        {
            if (timedOut && failureKind == ServiceOperationFailureKind.General)
                failureKind = ServiceOperationFailureKind.TimedOut;
            return new ServiceOperationResult(false, status, message, details, exitCode, timedOut,
                failureKind, false);
        }
    }

    public interface IProxiFyreServiceController : IDisposable
    {
        Task<ServiceStatusInfo> GetStatusAsync(CancellationToken cancellationToken);
        Task<ServiceOperationResult> StartAsync(string expectedEnginePath,
            Func<bool> preLaunchGuard, TimeSpan timeout, CancellationToken cancellationToken);
        Task<ServiceOperationResult> StopAsync(TimeSpan timeout, CancellationToken cancellationToken);
        Task<ServiceOperationResult> RestartAsync(string expectedEnginePath,
            Func<bool> preLaunchGuard, TimeSpan timeout, CancellationToken cancellationToken);
        Task<ServiceOperationResult> InstallAsync(string enginePath, TimeSpan timeout, CancellationToken cancellationToken);
        Task<ServiceOperationResult> UninstallAsync(string enginePath,
            Func<bool> preLaunchGuard, TimeSpan timeout, CancellationToken cancellationToken);

        /// <summary>
        /// Changes only the service startup type (Manual, Automatic, or Automatic (Delayed
        /// Start)). It never starts or stops the service. Automatic types require the same
        /// verified engine path and registration guard as Start; Manual accepts null for both.
        /// </summary>
        /// <param name="expectedCurrentStartType">The startup type the user saw before
        /// choosing; the change is refused when SCM reports anything else.</param>
        Task<ServiceOperationResult> SetStartTypeAsync(ProxiFyreServiceStartType startType,
            ProxiFyreServiceStartType expectedCurrentStartType, string expectedEnginePath,
            Func<bool> preLaunchGuard, TimeSpan timeout, CancellationToken cancellationToken);
    }

    public sealed class ProxiFyreServiceController : IProxiFyreServiceController
    {
        private readonly SemaphoreSlim _operationGate = new SemaphoreSlim(1, 1);
        private readonly IWindowsPacketFilterProbe _packetFilterProbe;
        private bool _disposed;

        public ProxiFyreServiceController()
            : this(new WindowsPacketFilterProbe())
        {
        }

        public ProxiFyreServiceController(IWindowsPacketFilterProbe packetFilterProbe)
        {
            _packetFilterProbe = packetFilterProbe ??
                                 throw new ArgumentNullException(nameof(packetFilterProbe));
        }

        public Task<ServiceStatusInfo> GetStatusAsync(CancellationToken cancellationToken)
        {
            ThrowIfDisposed();
            return Task.Run(() => GetStatusCore(cancellationToken), cancellationToken);
        }

        public Task<ServiceOperationResult> StartAsync(string expectedEnginePath,
            Func<bool> preLaunchGuard, TimeSpan timeout, CancellationToken cancellationToken)
        {
            ValidateServiceMutationRequest(expectedEnginePath, preLaunchGuard);
            return RunExclusiveAsync(() => StartCore(expectedEnginePath, preLaunchGuard,
                timeout, cancellationToken), cancellationToken);
        }

        public Task<ServiceOperationResult> StopAsync(TimeSpan timeout, CancellationToken cancellationToken)
        {
            return RunExclusiveAsync(() => StopCore(timeout, Stopwatch.StartNew(),
                cancellationToken), cancellationToken);
        }

        public Task<ServiceOperationResult> RestartAsync(string expectedEnginePath,
            Func<bool> preLaunchGuard, TimeSpan timeout, CancellationToken cancellationToken)
        {
            ValidateServiceMutationRequest(expectedEnginePath, preLaunchGuard);
            return RunExclusiveAsync(() => RestartCore(expectedEnginePath, preLaunchGuard,
                timeout, cancellationToken), cancellationToken);
        }

        public Task<ServiceOperationResult> InstallAsync(string enginePath, TimeSpan timeout, CancellationToken cancellationToken)
        {
            ValidateEnginePathArgument(enginePath);
            return RunExclusiveAsync(() => InstallCore(enginePath, timeout, cancellationToken), cancellationToken);
        }

        public Task<ServiceOperationResult> UninstallAsync(string enginePath,
            Func<bool> preLaunchGuard, TimeSpan timeout, CancellationToken cancellationToken)
        {
            ValidateEnginePathArgument(enginePath);
            if (preLaunchGuard == null)
                throw new ArgumentNullException(nameof(preLaunchGuard));
            return RunExclusiveAsync(() => UninstallCore(enginePath, preLaunchGuard, timeout,
                cancellationToken), cancellationToken);
        }

        public Task<ServiceOperationResult> SetStartTypeAsync(ProxiFyreServiceStartType startType,
            ProxiFyreServiceStartType expectedCurrentStartType, string expectedEnginePath,
            Func<bool> preLaunchGuard, TimeSpan timeout, CancellationToken cancellationToken)
        {
            if (!ServiceStartTypePolicy.IsSelectable(startType))
                throw new ArgumentOutOfRangeException(nameof(startType), startType,
                    "ProxiFyreUI can set only Manual, Automatic, or Automatic (Delayed Start).");
            if (expectedCurrentStartType == ProxiFyreServiceStartType.Unknown)
                throw new ArgumentOutOfRangeException(nameof(expectedCurrentStartType),
                    expectedCurrentStartType, "The current startup type must be known before it is changed.");
            if (ServiceStartTypePolicy.RequiresVerifiedEngine(startType))
                ValidateServiceMutationRequest(expectedEnginePath, preLaunchGuard);
            return RunExclusiveAsync(() => SetStartTypeCore(startType, expectedCurrentStartType,
                expectedEnginePath, preLaunchGuard, timeout, cancellationToken), cancellationToken);
        }

        private async Task<ServiceOperationResult> RunExclusiveAsync(Func<ServiceOperationResult> operation, CancellationToken cancellationToken)
        {
            ThrowIfDisposed();
            await _operationGate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                return await Task.Run(operation, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                _operationGate.Release();
            }
        }

        private ServiceOperationResult StartCore(string expectedEnginePath,
            Func<bool> preLaunchGuard, TimeSpan timeout, CancellationToken cancellationToken)
        {
            var operationClock = Stopwatch.StartNew();
            var status = GetStatusCore(cancellationToken);
            if (!status.IsInstallationKnown)
                return InstallationStateUnavailable(status);
            if (!status.IsInstalled)
                return ServiceOperationResult.Failed(status, "The ProxiFyre service is not installed.");
            if (status.State == ProxiFyreServiceState.Running)
                return ServiceOperationResult.Completed(status, "The ProxiFyre service is already running.");

            LifecycleExecutableLease payloadLease;
            try
            {
                payloadLease = AcquireTrustedEnginePayload(expectedEnginePath);
            }
            catch (Exception ex) when (IsPayloadValidationException(ex))
            {
                return FailureFromException("The service could not be started.", ex, cancellationToken);
            }

            using (payloadLease)
            {
                var locationFailure = GetUnprotectedServiceLocationFailure(status,
                    expectedEnginePath);
                if (locationFailure != null)
                    return locationFailure;

                var dependencyFailure = GetPacketFilterDependencyFailure(status);
                if (dependencyFailure != null)
                    return dependencyFailure;

                try
                {
                    return StartVerifiedCore(preLaunchGuard, timeout, operationClock,
                        cancellationToken);
                }
                catch (Exception ex) when (IsServiceException(ex))
                {
                    // Keep the verified payload leased while the final failure status is read.
                    return FailureFromException("The service could not be started.", ex,
                        cancellationToken);
                }
            }
        }

        private ServiceOperationResult StartVerifiedCore(Func<bool> preLaunchGuard,
            TimeSpan timeout, Stopwatch operationClock, CancellationToken cancellationToken)
        {
            var status = GetStatusCore(cancellationToken);
            if (!status.IsInstallationKnown)
                return InstallationStateUnavailable(status);
            if (!status.IsInstalled)
                return ServiceOperationResult.Failed(status, "The ProxiFyre service is not installed.");
            if (status.State == ProxiFyreServiceState.Running)
                return ServiceOperationResult.Completed(status, "The ProxiFyre service is already running.");

            using (var controller = new ServiceController(ProxiFyrePaths.ServiceName))
            {
                var launchDecision = ServicePreLaunchPolicy.Evaluate(timeout,
                    () => operationClock.Elapsed, preLaunchGuard);
                if (launchDecision == ServicePreLaunchDecision.TimedOut)
                    return ServiceOperationResult.Failed(status,
                        "The start operation timed out before the service could be started.",
                        null, null, true);
                if (launchDecision == ServicePreLaunchDecision.GuardRejected)
                {
                    return ServiceOperationResult.Failed(status,
                        "The registered ProxiFyre executable changed before the service could be started. " +
                        "No start request was sent.");
                }
                controller.Start();
                var remaining = ServiceOperationBudget.Remaining(timeout, operationClock.Elapsed);
                if (remaining <= TimeSpan.Zero)
                {
                    return ServiceOperationResult.Failed(GetStatusCore(cancellationToken),
                        "The service did not reach Running before the timeout.", null, null, true);
                }
                var startup = WaitForStartup(controller, remaining, cancellationToken);
                if (startup == ServiceStartupWaitResult.TimedOut)
                {
                    var current = GetStatusCore(cancellationToken);
                    return ServiceOperationResult.Failed(current,
                        "The service did not reach Running before the timeout.", null, null, true);
                }
                if (startup == ServiceStartupWaitResult.Failed)
                {
                    var current = GetStatusCore(cancellationToken);
                    return ServiceOperationResult.Failed(current,
                        "The service stopped during startup. Review the recent engine logs for the underlying error.",
                        null, null, false, ServiceOperationFailureKind.StartupFailed);
                }
            }

            return ServiceStartupCompletionEvaluator.Evaluate(GetStatusCore(cancellationToken));
        }

        private ServiceOperationResult StopCore(TimeSpan timeout, Stopwatch operationClock,
            CancellationToken cancellationToken, Func<bool> preStopGuard = null)
        {
            var status = GetStatusCore(cancellationToken);
            if (!status.IsInstallationKnown)
                return InstallationStateUnavailable(status);
            if (!status.IsInstalled)
                return ServiceOperationResult.Failed(status, "The ProxiFyre service is not installed.");
            if (status.State == ProxiFyreServiceState.Stopped)
                return ServiceOperationResult.Completed(status, "The ProxiFyre service is already stopped.");

            try
            {
                using (var controller = new ServiceController(ProxiFyrePaths.ServiceName))
                {
                    controller.Refresh();
                    // SCM accepts Stop directly for a paused service. Continuing first creates
                    // a ContinuePending race where a subsequent Stop can be rejected.
                    // Do not send a duplicate control when another caller has already started
                    // the stop transition, or when the service stopped after our first query.
                    if (controller.Status != ServiceControllerStatus.Stopped &&
                        controller.Status != ServiceControllerStatus.StopPending)
                    {
                        var stopDecision = ServicePreLaunchPolicy.Evaluate(timeout,
                            () => operationClock.Elapsed, preStopGuard);
                        if (stopDecision == ServicePreLaunchDecision.TimedOut)
                        {
                            return ServiceOperationResult.Failed(GetStatusCore(cancellationToken),
                                "The stop operation timed out before the service could be stopped.",
                                null, null, true);
                        }
                        if (stopDecision == ServicePreLaunchDecision.GuardRejected)
                        {
                            return ServiceOperationResult.Failed(GetStatusCore(cancellationToken),
                                "The registered ProxiFyre executable changed before the service could be stopped. " +
                                "No stop request was sent.");
                        }
                        controller.Stop();
                    }
                    var remaining = ServiceOperationBudget.Remaining(timeout,
                        operationClock.Elapsed);
                    if (remaining <= TimeSpan.Zero ||
                        !WaitForStatus(controller, ServiceControllerStatus.Stopped, remaining,
                            cancellationToken))
                    {
                        var current = GetStatusCore(cancellationToken);
                        return ServiceOperationResult.Failed(current,
                            "The service did not reach Stopped before the timeout.", null, null, true);
                    }
                }

                return ServiceStopCompletionEvaluator.Evaluate(GetStatusCore(cancellationToken));
            }
            catch (Exception ex) when (IsServiceException(ex))
            {
                return FailureFromException("The service could not be stopped.", ex, cancellationToken);
            }
        }

        private ServiceOperationResult RestartCore(string expectedEnginePath,
            Func<bool> preLaunchGuard, TimeSpan timeout, CancellationToken cancellationToken)
        {
            var started = Stopwatch.StartNew();
            var status = GetStatusCore(cancellationToken);
            if (!status.IsInstallationKnown)
                return InstallationStateUnavailable(status);
            if (!status.IsInstalled)
                return ServiceOperationResult.Failed(status, "The ProxiFyre service is not installed.");

            LifecycleExecutableLease payloadLease;
            try
            {
                payloadLease = AcquireTrustedEnginePayload(expectedEnginePath);
            }
            catch (Exception ex) when (IsPayloadValidationException(ex))
            {
                return FailureFromException("The service could not be restarted.", ex,
                    cancellationToken);
            }

            // Acquire before Stop so every executable/configuration file used by the service
            // remains the exact payload that was revalidated for the whole restart attempt.
            using (payloadLease)
            {
                var locationFailure = GetUnprotectedServiceLocationFailure(status,
                    expectedEnginePath);
                if (locationFailure != null)
                    return locationFailure;

                var dependencyFailure = GetPacketFilterDependencyFailure(status);
                if (dependencyFailure != null)
                    return dependencyFailure;

                try
                {
                    if (status.State != ProxiFyreServiceState.Stopped)
                    {
                        var stopBudget = ServiceOperationBudget.Remaining(timeout, started.Elapsed);
                        if (stopBudget <= TimeSpan.Zero)
                        {
                            return ServiceOperationResult.Failed(status,
                                "The restart operation timed out before the service could be stopped.",
                                null, null, true);
                        }
                        var stop = StopCore(timeout, started, cancellationToken, preLaunchGuard);
                        if (!stop.Success)
                            return stop;
                    }

                    var remaining = ServiceOperationBudget.Remaining(timeout, started.Elapsed);
                    if (remaining <= TimeSpan.Zero)
                        return ServiceOperationResult.Failed(GetStatusCore(cancellationToken),
                            "The restart operation timed out before the service could start.", null, null, true);

                    var start = StartVerifiedCore(preLaunchGuard, timeout, started,
                        cancellationToken);
                    return start.Success
                        ? ServiceOperationResult.Completed(start.Status,
                            "The ProxiFyre service restarted successfully.",
                            confirmsConfigurationReloaded: start.ConfirmsConfigurationReloaded)
                        : start;
                }
                catch (Exception ex) when (IsServiceException(ex))
                {
                    // Keep the verified payload leased while the final failure status is read.
                    return FailureFromException("The service could not be restarted.", ex,
                        cancellationToken);
                }
            }
        }

        private ServiceOperationResult InstallCore(string enginePath, TimeSpan timeout,
            CancellationToken cancellationToken)
        {
            var operationClock = Stopwatch.StartNew();
            var status = GetStatusCore(cancellationToken);
            if (!status.IsInstallationKnown)
                return InstallationStateUnavailable(status);
            if (status.State == ProxiFyreServiceState.DeletionPending)
            {
                return ServiceOperationResult.Failed(status,
                    "The ProxiFyre service is marked for deletion. Wait for Windows to finish removing it before installing again.");
            }
            if (status.IsInstalled)
            {
                return ServiceOperationResult.Completed(status,
                    "The ProxiFyre service is already installed.");
            }

            LifecycleExecutableLease payloadLease;
            try
            {
                payloadLease = AcquireTrustedEnginePayload(enginePath);
            }
            catch (Exception ex) when (IsPayloadValidationException(ex))
            {
                return FailureFromException("The service could not be installed.", ex,
                    cancellationToken);
            }

            using (payloadLease)
            {
                var locationFailure = GetUnprotectedServiceLocationFailure(status, enginePath);
                if (locationFailure != null)
                    return locationFailure;

                var dependencyFailure = GetPacketFilterDependencyFailure(status);
                return dependencyFailure ??
                       RunLifecycleCommandCore(enginePath, "install", timeout, operationClock,
                           cancellationToken, payloadAlreadyLeased: true);
            }
        }

        private ServiceOperationResult UninstallCore(string enginePath, Func<bool> preLaunchGuard,
            TimeSpan timeout, CancellationToken cancellationToken)
        {
            var started = Stopwatch.StartNew();
            var status = GetStatusCore(cancellationToken);
            if (!status.IsInstallationKnown)
                return InstallationStateUnavailable(status);
            if (status.State == ProxiFyreServiceState.NotInstalled)
            {
                return ServiceOperationResult.Completed(status,
                    "The ProxiFyre service is already uninstalled. Configuration and logs were preserved.");
            }
            if (status.State == ProxiFyreServiceState.DeletionPending)
            {
                return ServiceOperationResult.Completed(status,
                    "The ProxiFyre service is already marked for deletion. Windows will finish " +
                    "removing it after open service-management handles close.");
            }

            LifecycleExecutableLease payloadLease;
            try
            {
                payloadLease = AcquireTrustedEnginePayload(enginePath);
            }
            catch (Exception ex) when (IsPayloadValidationException(ex))
            {
                return FailureFromException("The service uninstall command could not be run.", ex,
                    cancellationToken);
            }

            using (payloadLease)
            {
                var locationFailure = GetUnprotectedServiceLocationFailure(status, enginePath,
                    isUninstall: true);
                if (locationFailure != null)
                    return locationFailure;

                if (ServiceOperationBudget.Remaining(timeout, started.Elapsed) <= TimeSpan.Zero)
                    return LifecycleCommandTimedOut("uninstall", cancellationToken);

                if (status.State != ProxiFyreServiceState.Stopped)
                {
                    var stopBudget = ServiceOperationBudget.Remaining(timeout, started.Elapsed);
                    if (stopBudget <= TimeSpan.Zero)
                    {
                        return ServiceOperationResult.Failed(status,
                            "The uninstall operation timed out before the service could be stopped.",
                            null, null, true);
                    }

                    var stop = StopCore(timeout, started, cancellationToken, preLaunchGuard);
                    if (!stop.Success)
                        return stop;

                    status = stop.Status ?? GetStatusCore(cancellationToken);
                    if (status.State == ProxiFyreServiceState.NotInstalled ||
                        status.State == ProxiFyreServiceState.DeletionPending)
                    {
                        return ServiceOperationResult.Completed(status,
                            status.State == ProxiFyreServiceState.NotInstalled
                                ? "The ProxiFyre service is already uninstalled. Configuration and logs were preserved."
                                : "The ProxiFyre service is already marked for deletion. Windows will finish " +
                                  "removing it after open service-management handles close.");
                    }
                    if (status.State != ProxiFyreServiceState.Stopped)
                    {
                        return ServiceOperationResult.Failed(status,
                            "The service did not remain stopped, so the uninstall command was not run.");
                    }
                }

                if (ServiceOperationBudget.Remaining(timeout, started.Elapsed) <= TimeSpan.Zero)
                {
                    return ServiceOperationResult.Failed(status,
                        "The uninstall operation timed out before the uninstall command could be run.",
                        null, null, true);
                }

                return RunLifecycleCommandCore(enginePath, "uninstall", timeout, started,
                    cancellationToken, preLaunchGuard, true);
            }
        }

        private ServiceOperationResult SetStartTypeCore(ProxiFyreServiceStartType startType,
            ProxiFyreServiceStartType expectedCurrentStartType, string expectedEnginePath,
            Func<bool> preLaunchGuard, TimeSpan timeout, CancellationToken cancellationToken)
        {
            var operationClock = Stopwatch.StartNew();
            var status = GetStatusCore(cancellationToken);
            if (!status.IsInstallationKnown)
                return InstallationStateUnavailable(status);
            if (!status.IsInstalled)
                return ServiceOperationResult.Failed(status, "The ProxiFyre service is not installed.");
            if (status.State == ProxiFyreServiceState.DeletionPending)
            {
                return ServiceOperationResult.Failed(status,
                    "The ProxiFyre service is marked for deletion; its startup type cannot be changed.");
            }
            if (status.StartType == startType)
            {
                return ServiceOperationResult.Completed(status,
                    "The ProxiFyre service startup type is already " +
                    ServiceStartTypeMapper.ToDisplayString(startType) + ".");
            }
            var unexpectedCurrent = ServiceStartTypeChangeEvaluator.CheckExpectedCurrent(
                expectedCurrentStartType, status);
            if (unexpectedCurrent != null)
                return unexpectedCurrent;

            if (!ServiceStartTypePolicy.RequiresVerifiedEngine(startType))
            {
                return ApplyStartTypeCore(startType, expectedCurrentStartType, preLaunchGuard,
                    timeout, operationClock, cancellationToken);
            }

            // Automatic start lets Windows run the registered LocalSystem executable at every
            // boot, so apply the same payload, location, and registration checks as Start.
            LifecycleExecutableLease payloadLease;
            try
            {
                payloadLease = AcquireTrustedEnginePayload(expectedEnginePath);
            }
            catch (Exception ex) when (IsPayloadValidationException(ex))
            {
                return FailureFromException("The service startup type could not be changed.", ex,
                    cancellationToken);
            }

            using (payloadLease)
            {
                var locationFailure = GetUnprotectedServiceLocationFailure(status,
                    expectedEnginePath);
                if (locationFailure != null)
                    return locationFailure;

                return ApplyStartTypeCore(startType, expectedCurrentStartType, preLaunchGuard,
                    timeout, operationClock, cancellationToken);
            }
        }

        private ServiceOperationResult ApplyStartTypeCore(ProxiFyreServiceStartType startType,
            ProxiFyreServiceStartType expectedCurrentStartType, Func<bool> preLaunchGuard,
            TimeSpan timeout, Stopwatch operationClock, CancellationToken cancellationToken)
        {
            var decision = ServicePreLaunchPolicy.Evaluate(timeout, () => operationClock.Elapsed,
                preLaunchGuard);
            if (decision == ServicePreLaunchDecision.TimedOut)
            {
                return ServiceOperationResult.Failed(GetStatusCore(cancellationToken),
                    "The startup type change timed out before it could be applied. No change was made.",
                    null, null, true);
            }
            if (decision == ServicePreLaunchDecision.GuardRejected)
            {
                return ServiceOperationResult.Failed(GetStatusCore(cancellationToken),
                    "The registered ProxiFyre executable changed before the startup type could be changed. " +
                    "No change was made.");
            }

            // Payload verification can take a moment; compare once more with what the user saw
            // immediately before the write.
            var unexpectedCurrent = ServiceStartTypeChangeEvaluator.CheckExpectedCurrent(
                expectedCurrentStartType, GetStatusCore(cancellationToken));
            if (unexpectedCurrent != null)
                return unexpectedCurrent;

            try
            {
                NativeServiceStartConfiguration.Apply(ProxiFyrePaths.ServiceName, startType);
            }
            catch (ServiceStartTypePartialChangeException ex)
            {
                return ServiceStartTypeChangeEvaluator.EvaluatePartial(startType,
                    GetStatusCore(cancellationToken), ex);
            }
            catch (Exception ex) when (IsServiceException(ex))
            {
                return FailureFromException("The service startup type was not changed.", ex,
                    cancellationToken);
            }

            return ServiceStartTypeChangeEvaluator.Evaluate(startType,
                GetStatusCore(cancellationToken));
        }

        private ServiceOperationResult GetPacketFilterDependencyFailure(ServiceStatusInfo serviceStatus)
        {
            var dependency = _packetFilterProbe.GetStatus();
            if (dependency.IsAvailable)
                return null;

            return ServiceOperationResult.Failed(serviceStatus, dependency.StartupMessage,
                dependency.Details, null, false, ServiceOperationFailureKind.DependencyUnavailable);
        }

        private ServiceOperationResult RunLifecycleCommandCore(string enginePath, string command,
            TimeSpan timeout, Stopwatch operationClock, CancellationToken cancellationToken,
            Func<bool> preLaunchGuard = null, bool payloadAlreadyLeased = false)
        {
            var output = new StringBuilder();
            var error = new StringBuilder();

            try
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (ServiceOperationBudget.Remaining(timeout, operationClock.Elapsed) <=
                    TimeSpan.Zero)
                    return LifecycleCommandTimedOut(command, cancellationToken);

                var startInfo = new ProcessStartInfo
                {
                    FileName = enginePath,
                    Arguments = command,
                    WorkingDirectory = Path.GetDirectoryName(enginePath),
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using (var executableLease = payloadAlreadyLeased
                           ? null
                           : AcquireTrustedEnginePayload(enginePath))
                using (var process = new Process { StartInfo = startInfo })
                {
                    process.OutputDataReceived += (sender, args) => { if (args.Data != null) lock (output) output.AppendLine(args.Data); };
                    process.ErrorDataReceived += (sender, args) => { if (args.Data != null) lock (error) error.AppendLine(args.Data); };
                    var launchDecision = ServicePreLaunchPolicy.Evaluate(timeout,
                        () => operationClock.Elapsed, preLaunchGuard);
                    if (launchDecision == ServicePreLaunchDecision.TimedOut)
                        return LifecycleCommandTimedOut(command, cancellationToken);
                    if (launchDecision == ServicePreLaunchDecision.GuardRejected)
                    {
                        return ServiceOperationResult.Failed(GetStatusCore(cancellationToken),
                            "The service registration changed before the uninstall command could run. " +
                            "No uninstall command was launched.");
                    }
                    process.Start();
                    process.BeginOutputReadLine();
                    process.BeginErrorReadLine();

                    while (true)
                    {
                        if (cancellationToken.IsCancellationRequested)
                        {
                            TerminateLifecycleProcess(process);
                            cancellationToken.ThrowIfCancellationRequested();
                        }

                        var remaining = ServiceOperationBudget.Remaining(timeout,
                            operationClock.Elapsed);
                        if (remaining > TimeSpan.Zero)
                        {
                            var waitMilliseconds = Math.Max(1,
                                Math.Min(150, (int)Math.Ceiling(remaining.TotalMilliseconds)));
                            if (process.WaitForExit(waitMilliseconds))
                                break;
                            continue;
                        }

                        TerminateLifecycleProcess(process);
                        var timedOutStatus = GetStatusCore(CancellationToken.None);
                        return ServiceOperationResult.Failed(timedOutStatus,
                            $"The service {command} command timed out.", CombineOutput(output, error), null, true);
                    }

                    process.WaitForExit();
                    var exitCode = process.ExitCode;
                    var status = GetStatusCore(cancellationToken);
                    var details = CombineOutput(output, error);
                    if (command == "uninstall")
                        return ServiceUninstallCompletionEvaluator.Evaluate(status, details, exitCode);

                    // Never treat Error/Unknown as proof that a lifecycle command worked. The
                    // UI remains conservative on those states, while install success requires
                    // an actual installed state from SCM.
                    if (exitCode == 0 && status.HasConcreteInstalledState)
                    {
                        return ServiceOperationResult.Completed(status,
                            "The ProxiFyre service was installed.", details, exitCode);
                    }

                    return ServiceOperationResult.Failed(status,
                        $"The service {command} command failed.", details, exitCode);
                }
            }
            catch (Exception ex) when (IsServiceException(ex) || IsPayloadValidationException(ex))
            {
                return FailureFromException($"The service {command} command could not be run.", ex, cancellationToken);
            }
        }

        private ServiceOperationResult LifecycleCommandTimedOut(string command,
            CancellationToken cancellationToken)
        {
            return ServiceOperationResult.Failed(GetStatusCore(cancellationToken),
                $"The service {command} command timed out before it could be launched.",
                null, null, true);
        }

        private static void TerminateLifecycleProcess(Process process)
        {
            if (process == null)
                return;

            try
            {
                if (!process.HasExited)
                    process.Kill();
            }
            catch (InvalidOperationException)
            {
            }
            catch (Win32Exception)
            {
            }

            try
            {
                if (process.WaitForExit(5000))
                    process.WaitForExit(); // Drain asynchronous stdout/stderr callbacks.
            }
            catch (InvalidOperationException)
            {
            }
        }

        private static string CombineOutput(StringBuilder output, StringBuilder error)
        {
            lock (output)
            lock (error)
            {
                return (output.ToString() + error.ToString()).Trim();
            }
        }

        private static ServiceOperationResult InstallationStateUnavailable(ServiceStatusInfo status)
        {
            return ServiceOperationResult.Failed(status,
                "The ProxiFyre service installation state could not be verified.");
        }

        private ServiceOperationResult FailureFromException(string message, Exception exception, CancellationToken cancellationToken)
        {
            ServiceStatusInfo status;
            try { status = GetStatusCore(cancellationToken); }
            catch { status = new ServiceStatusInfo(ProxiFyreServiceState.Error, exception.Message); }

            return ServiceOperationResult.Failed(status, FriendlyServiceError(message, exception),
                exception.ToString(), null, false,
                ServiceOperationFailureClassifier.Classify(exception));
        }

        private static string FriendlyServiceError(string prefix, Exception exception)
        {
            var native = exception as Win32Exception ?? exception.InnerException as Win32Exception;
            if (native != null)
            {
                if (native.NativeErrorCode == 5)
                    return prefix + " Access was denied; run ProxiFyreUI as administrator.";
                if (native.NativeErrorCode == 1072)
                    return prefix + " The service is marked for deletion; close service-management tools and retry.";
                if (native.NativeErrorCode == 2)
                    return prefix + " The registered service executable could not be found.";
                if (native.NativeErrorCode == 1068 || native.NativeErrorCode == 1075)
                    return prefix + " The Windows Packet Filter (NDISRD) dependency is unavailable. " +
                           "Install WinpkFilter from " + WindowsPacketFilterStatus.DownloadUrl +
                           ", restart Windows if requested, and try again.";
            }

            return prefix + " " + exception.Message;
        }

        private static ServiceStatusInfo GetStatusCore(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                ProxiFyreServiceState state;
                using (var controller = new ServiceController(ProxiFyrePaths.ServiceName))
                {
                    state = MapStatus(controller.Status);
                }
                return new ServiceStatusInfo(state, null, QueryStartTypeOrUnknown());
            }
            catch (Exception ex) when (IsMissingService(ex))
            {
                return new ServiceStatusInfo(ProxiFyreServiceState.NotInstalled);
            }
            catch (Exception ex) when (IsMarkedForDeletion(ex))
            {
                return new ServiceStatusInfo(ProxiFyreServiceState.DeletionPending);
            }
            catch (Exception ex) when (IsServiceException(ex))
            {
                return new ServiceStatusInfo(ProxiFyreServiceState.Error, ex.Message);
            }
        }

        private static ProxiFyreServiceStartType QueryStartTypeOrUnknown()
        {
            // The startup type is informational for status refreshes. A failure to read it, for
            // example a service removed between the two queries, must not turn a valid state
            // into an error; the selector then shows Unknown until the next refresh.
            try
            {
                return NativeServiceStartConfiguration.Query(ProxiFyrePaths.ServiceName);
            }
            catch (Exception ex) when (ex is Win32Exception || ex is InvalidOperationException ||
                                       ex is OutOfMemoryException)
            {
                return ProxiFyreServiceStartType.Unknown;
            }
        }

        private static bool WaitForStatus(ServiceController controller, ServiceControllerStatus target,
            TimeSpan timeout, CancellationToken cancellationToken)
        {
            var stopwatch = Stopwatch.StartNew();
            while (stopwatch.Elapsed < timeout)
            {
                cancellationToken.ThrowIfCancellationRequested();
                controller.Refresh();
                if (controller.Status == target)
                    return true;
                Thread.Sleep(150);
            }

            controller.Refresh();
            return controller.Status == target;
        }

        private enum ServiceStartupWaitResult
        {
            Running,
            Failed,
            TimedOut
        }

        private static ServiceStartupWaitResult WaitForStartup(ServiceController controller,
            TimeSpan timeout, CancellationToken cancellationToken)
        {
            var stopwatch = Stopwatch.StartNew();
            while (stopwatch.Elapsed < timeout)
            {
                cancellationToken.ThrowIfCancellationRequested();
                controller.Refresh();
                var observation = ServiceStartupStateClassifier.Classify(MapStatus(controller.Status));
                if (observation == ServiceStartupObservation.Running)
                    return ServiceStartupWaitResult.Running;
                if (observation == ServiceStartupObservation.Failed)
                    return ServiceStartupWaitResult.Failed;
                Thread.Sleep(150);
            }

            controller.Refresh();
            var finalObservation = ServiceStartupStateClassifier.Classify(MapStatus(controller.Status));
            if (finalObservation == ServiceStartupObservation.Running)
                return ServiceStartupWaitResult.Running;
            return finalObservation == ServiceStartupObservation.Failed
                ? ServiceStartupWaitResult.Failed
                : ServiceStartupWaitResult.TimedOut;
        }

        private static ProxiFyreServiceState MapStatus(ServiceControllerStatus status)
        {
            switch (status)
            {
                case ServiceControllerStatus.Stopped: return ProxiFyreServiceState.Stopped;
                case ServiceControllerStatus.StartPending: return ProxiFyreServiceState.StartPending;
                case ServiceControllerStatus.StopPending: return ProxiFyreServiceState.StopPending;
                case ServiceControllerStatus.Running: return ProxiFyreServiceState.Running;
                case ServiceControllerStatus.Paused: return ProxiFyreServiceState.Paused;
                case ServiceControllerStatus.PausePending: return ProxiFyreServiceState.PausePending;
                case ServiceControllerStatus.ContinuePending: return ProxiFyreServiceState.ContinuePending;
                default: return ProxiFyreServiceState.Unknown;
            }
        }

        private static bool IsMissingService(Exception exception)
        {
            var native = exception as Win32Exception ?? exception.InnerException as Win32Exception;
            return native != null && native.NativeErrorCode == 1060;
        }

        private static bool IsMarkedForDeletion(Exception exception)
        {
            var native = exception as Win32Exception ?? exception.InnerException as Win32Exception;
            return native != null && native.NativeErrorCode == 1072;
        }

        private static bool IsServiceException(Exception exception)
        {
            return exception is InvalidOperationException || exception is Win32Exception ||
                   exception is System.ServiceProcess.TimeoutException || exception is UnauthorizedAccessException;
        }

        private static bool IsPayloadValidationException(Exception exception)
        {
            return exception is IOException || exception is UnauthorizedAccessException ||
                   exception is ArgumentException || exception is NotSupportedException ||
                   exception is Win32Exception;
        }

        private static LifecycleExecutableLease AcquireTrustedEnginePayload(string enginePath)
        {
            return LifecycleExecutableLease.Acquire(
                EngineExecutableValidator.GetLifecyclePayloadPaths(enginePath),
                EngineExecutableValidator.IsTrustedPayloadFile);
        }

        private static ServiceOperationResult GetUnprotectedServiceLocationFailure(
            ServiceStatusInfo status, string enginePath, bool isUninstall = false)
        {
#if DEBUG
            // Repository builds intentionally run from a developer-writable output directory.
            return null;
#else
            string reason;
            if (ServiceInstallLocationPolicy.IsProtected(enginePath, out reason))
                return null;

            var remediation = isUninstall
                ? "For an MSI installation, remove ProxiFyre from Windows Installed apps. " +
                  "For a manual service, place an official complete release in an " +
                  "administrator-protected fixed-volume directory, then retry the uninstall."
                : status != null && status.IsInstalled
                ? "Stop and uninstall the existing service, exit this GUI, then copy or extract " +
                  "the complete release using the official installer into a protected per-machine " +
                  "directory (normally under Program Files). Launch the GUI from that copy and " +
                  "install the service again."
                : "Install the complete release with the official installer into a protected " +
                  "per-machine directory (normally under Program Files), launch the GUI from " +
                  "that copy, and install the service. The GUI will not rewrite permissions on " +
                  "a user-controlled directory in place.";
            return ServiceOperationResult.Failed(status,
                "A privileged ProxiFyre service operation cannot execute code from a location writable by " +
                "standard users. " + remediation, reason);
#endif
        }

        private static void ValidateServiceMutationRequest(string expectedEnginePath,
            Func<bool> preLaunchGuard)
        {
            ValidateEnginePathArgument(expectedEnginePath);
            if (preLaunchGuard == null)
                throw new ArgumentNullException(nameof(preLaunchGuard));
        }

        private static void ValidateEnginePathArgument(string enginePath)
        {
            if (string.IsNullOrWhiteSpace(enginePath) ||
                !ProxiFyrePaths.IsEngineExecutable(enginePath) ||
                !IsFullyQualifiedWindowsPath(enginePath))
            {
                throw new ArgumentException(
                    "A fully qualified ProxiFyre.exe path is required.", nameof(enginePath));
            }

            // Force the same canonicalization checks used by the payload lease without requiring
            // an SCM ImagePath representation. A direct executable path may legitimately contain
            // spaces without surrounding quotes.
            Path.GetFullPath(enginePath);
        }

        private static bool IsFullyQualifiedWindowsPath(string path)
        {
            if (path.Length >= 3 && char.IsLetter(path[0]) && path[1] == ':' &&
                (path[2] == Path.DirectorySeparatorChar ||
                 path[2] == Path.AltDirectorySeparatorChar))
                return true;

            return path.Length >= 3 &&
                   (path[0] == Path.DirectorySeparatorChar ||
                    path[0] == Path.AltDirectorySeparatorChar) &&
                   (path[1] == Path.DirectorySeparatorChar ||
                    path[1] == Path.AltDirectorySeparatorChar) &&
                   path[2] != Path.DirectorySeparatorChar &&
                   path[2] != Path.AltDirectorySeparatorChar;
        }

        private void ThrowIfDisposed()
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(ProxiFyreServiceController));
        }

        public void Dispose()
        {
            if (_disposed)
                return;
            _disposed = true;
            // The application can close while a background SCM wait is unwinding. Do not
            // dispose the semaphore here: RunExclusiveAsync must still be able to Release it.
            // It has no native resource until its WaitHandle is requested, which this class
            // never does, and the process is exiting after this lifetime-scoped controller.
        }
    }

    /// <summary>
    /// Reads and writes the ProxiFyreService startup type through the SCM API. Only the start
    /// type and the delayed-auto-start flag are touched; every other service setting is passed
    /// as SERVICE_NO_CHANGE.
    /// </summary>
    internal static class NativeServiceStartConfiguration
    {
        private const uint ScManagerConnect = 0x0001;
        private const uint ServiceQueryConfig = 0x0001;
        private const uint ServiceChangeConfig = 0x0002;
        private const uint ServiceNoChange = 0xFFFFFFFF;
        private const uint ServiceConfigDelayedAutoStartInfo = 3;
        private const int ErrorInsufficientBuffer = 122;
        private const int QueryServiceConfigStartTypeOffset = 4;
        private const int MaximumQueryBufferSize = 8 * 1024;

        public static ProxiFyreServiceStartType Query(string serviceName)
        {
            using (var manager = OpenManager())
            using (var service = OpenServiceHandle(manager, serviceName, ServiceQueryConfig))
            {
                var nativeStartType = QueryNativeStartType(service);
                var delayed = nativeStartType == ServiceStartTypeMapper.ServiceAutoStart &&
                              QueryDelayedAutoStart(service);
                return ServiceStartTypeMapper.FromNative(nativeStartType, delayed);
            }
        }

        public static void Apply(string serviceName, ProxiFyreServiceStartType startType)
        {
            using (var manager = OpenManager())
            using (var service = OpenServiceHandle(manager, serviceName,
                       ServiceQueryConfig | ServiceChangeConfig))
            {
                ServiceStartTypeWriter.Apply(new OpenServiceApi(service), startType);
            }
        }

        private sealed class OpenServiceApi : IServiceStartConfigurationApi
        {
            private readonly ServiceHandle _service;

            public OpenServiceApi(ServiceHandle service)
            {
                _service = service;
            }

            public void ChangeStartType(uint nativeStartType)
            {
                if (!ChangeServiceConfig(_service, ServiceNoChange, nativeStartType,
                        ServiceNoChange, null, null, IntPtr.Zero, null, null, null, null))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
            }

            public void ChangeDelayedAutoStart(bool delayedAutoStart)
            {
                var info = new ServiceDelayedAutoStartInfo
                {
                    DelayedAutostart = delayedAutoStart ? 1 : 0
                };
                if (!ChangeServiceConfig2(_service, ServiceConfigDelayedAutoStartInfo, ref info))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
            }
        }

        private static ServiceHandle OpenManager()
        {
            var manager = OpenSCManager(null, null, ScManagerConnect);
            if (manager.IsInvalid)
            {
                var error = Marshal.GetLastWin32Error();
                manager.Dispose();
                throw new Win32Exception(error);
            }
            return manager;
        }

        private static ServiceHandle OpenServiceHandle(ServiceHandle manager, string serviceName,
            uint access)
        {
            var service = OpenService(manager, serviceName, access);
            if (service.IsInvalid)
            {
                var error = Marshal.GetLastWin32Error();
                service.Dispose();
                throw new Win32Exception(error);
            }
            return service;
        }

        private static uint QueryNativeStartType(ServiceHandle service)
        {
            uint needed;
            if (QueryServiceConfig(service, IntPtr.Zero, 0, out needed))
                throw new InvalidOperationException("QueryServiceConfig returned no configuration.");
            var error = Marshal.GetLastWin32Error();
            if (error != ErrorInsufficientBuffer)
                throw new Win32Exception(error);
            if (needed < QueryServiceConfigStartTypeOffset + sizeof(uint) ||
                needed > MaximumQueryBufferSize)
                throw new InvalidOperationException("QueryServiceConfig reported an unexpected buffer size.");

            var buffer = Marshal.AllocHGlobal((int)needed);
            try
            {
                if (!QueryServiceConfig(service, buffer, needed, out needed))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                return unchecked((uint)Marshal.ReadInt32(buffer, QueryServiceConfigStartTypeOffset));
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }

        private static bool QueryDelayedAutoStart(ServiceHandle service)
        {
            var size = (uint)Marshal.SizeOf(typeof(ServiceDelayedAutoStartInfo));
            var buffer = Marshal.AllocHGlobal((int)size);
            try
            {
                uint needed;
                if (!QueryServiceConfig2(service, ServiceConfigDelayedAutoStartInfo, buffer, size,
                        out needed))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                return Marshal.ReadInt32(buffer) != 0;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ServiceDelayedAutoStartInfo
        {
            public int DelayedAutostart;
        }

        private sealed class ServiceHandle : SafeHandleZeroOrMinusOneIsInvalid
        {
            private ServiceHandle()
                : base(true)
            {
            }

            protected override bool ReleaseHandle()
            {
                return CloseServiceHandle(handle);
            }
        }

        [DllImport("advapi32.dll", EntryPoint = "OpenSCManagerW", CharSet = CharSet.Unicode,
            ExactSpelling = true, SetLastError = true)]
        private static extern ServiceHandle OpenSCManager(string machineName, string databaseName,
            uint desiredAccess);

        [DllImport("advapi32.dll", EntryPoint = "OpenServiceW", CharSet = CharSet.Unicode,
            ExactSpelling = true, SetLastError = true)]
        private static extern ServiceHandle OpenService(ServiceHandle manager, string serviceName,
            uint desiredAccess);

        [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseServiceHandle(IntPtr handle);

        [DllImport("advapi32.dll", EntryPoint = "QueryServiceConfigW", CharSet = CharSet.Unicode,
            ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool QueryServiceConfig(ServiceHandle service, IntPtr buffer,
            uint bufferSize, out uint bytesNeeded);

        [DllImport("advapi32.dll", EntryPoint = "QueryServiceConfig2W", CharSet = CharSet.Unicode,
            ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool QueryServiceConfig2(ServiceHandle service, uint infoLevel,
            IntPtr buffer, uint bufferSize, out uint bytesNeeded);

        [DllImport("advapi32.dll", EntryPoint = "ChangeServiceConfigW", CharSet = CharSet.Unicode,
            ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ChangeServiceConfig(ServiceHandle service, uint serviceType,
            uint startType, uint errorControl, string binaryPathName, string loadOrderGroup,
            IntPtr tagId, string dependencies, string serviceStartName, string password,
            string displayName);

        [DllImport("advapi32.dll", EntryPoint = "ChangeServiceConfig2W", CharSet = CharSet.Unicode,
            ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ChangeServiceConfig2(ServiceHandle service, uint infoLevel,
            ref ServiceDelayedAutoStartInfo info);
    }
}
