#include "pch.h"
#include "Socksifier.h"
#include "socksify_unmanaged.h"
#include <exception>

// ReSharper disable CppInconsistentNaming

/// <summary>
/// Initializes a new instance of the <see cref="Socksifier"/> class with the specified log level.
/// Sets up the unmanaged core, log event, and starts the logging thread.
/// </summary>
/// <param name="log_level">The logging level to use.</param>
/// <param name="bypassUnresolvedProcesses">Whether unresolved process owners must remain direct.</param>
Socksifier::Socksifier::Socksifier(LogLevel log_level, const bool bypassUnresolvedProcesses)
{
    bypass_unresolved_processes_ = bypassUnresolvedProcesses;

    // Default poll interval (ms). Without this the field is 0 and log_thread() busy-spins
    // (WaitOne(0)) until the managed side assigns LogEventInterval.
    log_event_interval_ = 1000;

    try
    {
        unmanaged_ptr_ = socksify_unmanaged::get_instance(
            static_cast<log_level_mx>(log_level),
            bypassUnresolvedProcesses);
    }
    catch (const std::exception& exception)
    {
        throw gcnew InvalidOperationException(String::Format(
            "The native proxy engine could not be initialized: {0}",
            gcnew String(exception.what())));
    }
    catch (...)
    {
        throw gcnew InvalidOperationException(
            "The native proxy engine could not be initialized because of an unknown native error.");
    }

    log_event_ = gcnew Threading::AutoResetEvent(false);
    unmanaged_ptr_->set_log_event(static_cast<HANDLE>(log_event_->SafeWaitHandle->DangerousGetHandle()));
    logging_thread_ = gcnew Threading::Thread(gcnew Threading::ThreadStart(this, &Socksifier::log_thread));
    logging_thread_->Start();
}

/// <summary>
/// Finalizer for the <see cref="Socksifier"/> class.
/// Ensures the logging thread is stopped and unmanaged resources are released.
/// </summary>
Socksifier::Socksifier::!Socksifier()
{
    // The finalizer runs without an explicit Dispose when the process or AppDomain is shutting
    // down; subscribers may be gone by then, so it raises no log events.
    if (!explicit_dispose_)
    {
        msclr::lock delivery_lock(log_delivery_lock_);
        finalizer_only_ = true;
    }

    // Stop the engine first, while the logging thread still runs, so the lines it logs while
    // stopping (for example "Process tree tracking stopped") reach the native log queue and are
    // delivered. Stopping the logging thread first lost every line logged during the stop.
    if (unmanaged_ptr_)
    {
        [[maybe_unused]] auto result = unmanaged_ptr_->stop();
    }

    // One final drain on this thread. The logging thread and this drain take turns under
    // log_delivery_lock_, and each batch is moved out of the queue under the logger's own lock,
    // so no line is delivered twice or lost.
    deliver_pending_logs();

    // Set flag that we are going to exit
    logger_thread_active_ = false;

    if (log_event_ != nullptr)
        log_event_->Set();

    if (logging_thread_ != nullptr && logging_thread_->IsAlive)
        logging_thread_->Join();

    // Release unmanaged core (a process-wide singleton; only this reference is dropped)
    unmanaged_ptr_ = nullptr;

    // Dispose the AutoResetEvent
    if (log_event_ != nullptr)
    {
        log_event_->Close();
        log_event_ = nullptr;
    }
}

/// <summary>
/// Destructor for the <see cref="Socksifier"/> class.
/// Calls the finalizer to clean up resources.
/// </summary>
Socksifier::Socksifier::~Socksifier()
{
    explicit_dispose_ = true;
    this->!Socksifier();

    // Clear the singleton so a subsequent GetInstance() (e.g. on a service restart within the
    // same process) creates a fresh, usable instance instead of returning this disposed one
    // (whose unmanaged core is gone), which would silently disable proxying.
    msclr::lock l(Socksifier::typeid);
    if (instance_ == this)
        instance_ = nullptr;
}

/// <summary>
/// Thread procedure for processing and dispatching log events.
/// Waits for log events or interval, reads logs from the unmanaged core, and raises managed log events.
/// </summary>
void Socksifier::Socksifier::log_thread()
{
    do
    {
        log_event_->WaitOne(log_event_interval_);

        // Exit if thread was awakened to do it
        if (!logger_thread_active_)
            break;

        deliver_pending_logs();
    } while (logger_thread_active_);
}

/// <summary>
/// Reads the pending native log entries and raises LogEvent with them. Called by the logging
/// thread and, once, by the finalizer after the engine has stopped. Serialized by
/// log_delivery_lock_: a batch is read and raised under that lock, so batches are delivered in
/// the order they were read. On the finalizer path (not an explicit Dispose) no event is raised:
/// the process or AppDomain may be shutting down and subscribers may be gone; the queue is left
/// as it is.
/// </summary>
void Socksifier::Socksifier::deliver_pending_logs()
{
    msclr::lock delivery_lock(log_delivery_lock_);
    if (finalizer_only_ || unmanaged_ptr_ == nullptr)
        return;

    if (auto log = unmanaged_ptr_->read_log(); !log.empty())
    {
        auto managed_log_list = gcnew Collections::Generic::List<LogEntry^>;
        for (auto& [fst, snd] : log)
        {
            if (std::holds_alternative<std::string>(snd))
                managed_log_list->Add(gcnew LogEntry(fst, ProxyGatewayEvent::Message,
                    gcnew String(std::get<std::string>(snd).c_str())));
            else
            {
                switch (std::get<event_mx>(snd).type)
                {
                case event_type_mx::connected:
                    managed_log_list->Add(gcnew LogEntry(fst, ProxyGatewayEvent::Connected, nullptr));
                    break;
                case event_type_mx::disconnected:
                    managed_log_list->Add(gcnew LogEntry(fst, ProxyGatewayEvent::Disconnected, nullptr));
                    break;
                case event_type_mx::address_error:
                    managed_log_list->Add(gcnew LogEntry(fst, ProxyGatewayEvent::AddressError, nullptr));
                    break;
                default:
                    break;
                }
            }
        }

        try
        {
            LogEvent(this, gcnew LogEventArgs(managed_log_list));
        }
        catch (Exception^)
        {
            // A subscriber that fails must not break the logging thread or the shutdown.
        }
    }
}

/// <summary>
/// Gets the current log limit from the unmanaged core.
/// </summary>
/// <returns>The log limit.</returns>
UInt32 Socksifier::Socksifier::GetLogLimit()
{
    return unmanaged_ptr_->get_log_limit();
}

/// <summary>
/// Sets the log limit in the unmanaged core.
/// </summary>
/// <param name="value">The new log limit.</param>
void Socksifier::Socksifier::SetLogLimit(const UInt32 value)
{
    unmanaged_ptr_->set_log_limit(value);
}

/// <summary>
/// Gets the singleton instance of the <see cref="Socksifier"/> class with the specified log level.
/// </summary>
/// <param name="log_level">The logging level to use.</param>
/// <returns>The singleton instance.</returns>
Socksifier::Socksifier^ Socksifier::Socksifier::GetInstance(const LogLevel log_level)
{
    return GetInstance(log_level, false);
}

/// <summary>
/// Gets the current singleton with an explicit unresolved-owner policy, creating it if needed.
/// </summary>
/// <param name="log_level">The logging level to use.</param>
/// <param name="bypassUnresolvedProcesses">Whether unresolved process owners must remain direct.</param>
/// <returns>The singleton instance.</returns>
Socksifier::Socksifier^ Socksifier::Socksifier::GetInstance(const LogLevel log_level,
    const bool bypassUnresolvedProcesses)
{
    msclr::lock l(Socksifier::typeid);

    if (instance_ == nullptr)
        instance_ = gcnew Socksifier(log_level, bypassUnresolvedProcesses);
    else if (instance_->bypass_unresolved_processes_ != bypassUnresolvedProcesses)
        throw gcnew InvalidOperationException(
            "The Socksifier singleton is already initialized with a different unresolved-owner policy.");

    return instance_;
}

/// <summary>
/// Gets the singleton instance of the <see cref="Socksifier"/> class with the default log level.
/// </summary>
/// <returns>The singleton instance.</returns>
Socksifier::Socksifier^ Socksifier::Socksifier::GetInstance()
{
    return GetInstance(LogLevel::All);
}

/// <summary>
/// Starts the proxy gateway via the unmanaged core.
/// </summary>
/// <returns>True if started successfully, otherwise false.</returns>
bool Socksifier::Socksifier::Start()
{
    if (unmanaged_ptr_)
        return unmanaged_ptr_->start();

    return false;
}

/// <summary>
/// Stops the proxy gateway via the unmanaged core.
/// </summary>
/// <returns>True if stopped successfully, otherwise false.</returns>
bool Socksifier::Socksifier::Stop()
{
    if (unmanaged_ptr_)
        return unmanaged_ptr_->stop();
    return false;
}

/// <summary>
/// Enables LAN traffic bypass.
/// When enabled, traffic to/from local network ranges will pass through without being proxied.
/// </summary>
void Socksifier::Socksifier::SetBypassLan()
{
    if (unmanaged_ptr_)
    {
        unmanaged_ptr_->set_bypass_lan();
    }
}

/// <summary>
/// Adds a SOCKS5 proxy to the gateway.
/// </summary>
/// <param name="endpoint">The proxy endpoint (IP:Port).</param>
/// <param name="username">The username for authentication.</param>
/// <param name="password">The password for authentication.</param>
/// <param name="protocols">The supported protocols.</param>
/// <param name="addressFamilies">The supported destination address families.</param>
/// <param name="start">Whether to start the proxy immediately.</param>
/// <returns>A handle to the proxy instance, or -1 on failure.</returns>
IntPtr Socksifier::Socksifier::AddSocks5Proxy(String^ endpoint, String^ username, String^ password,
    SupportedProtocolsEnum protocols, SupportedAddressFamiliesEnum addressFamilies, const bool start)
{
    return AddSocks5Proxy(
        endpoint,
        username,
        password,
        protocols,
        addressFamilies,
        Socks5TransportEnum::TCP,
        nullptr,
        nullptr,
        false,
        start);
}

/// <summary>
/// Adds a SOCKS5 proxy to the gateway with an explicit upstream transport.
/// </summary>
/// <param name="endpoint">The proxy endpoint (IP:Port).</param>
/// <param name="username">The username for authentication.</param>
/// <param name="password">The password for authentication.</param>
/// <param name="protocols">The supported protocols.</param>
/// <param name="addressFamilies">The supported destination address families.</param>
/// <param name="transport">The upstream transport.</param>
/// <param name="tlsServerName">TLS SNI and certificate validation name.</param>
/// <param name="tlsPinnedSha256">Optional SHA-256 certificate fingerprint pin.</param>
/// <param name="tlsAllowInvalidCertificate">Whether to bypass normal certificate validation.</param>
/// <param name="start">Whether to start the proxy immediately.</param>
/// <returns>A handle to the proxy instance, or -1 on failure.</returns>
IntPtr Socksifier::Socksifier::AddSocks5Proxy(String^ endpoint, String^ username, String^ password,
    SupportedProtocolsEnum protocols, SupportedAddressFamiliesEnum addressFamilies, Socks5TransportEnum transport,
    String^ tlsServerName, String^ tlsPinnedSha256, const bool tlsAllowInvalidCertificate, const bool start)
{
    if (!unmanaged_ptr_)
        return static_cast<IntPtr>(-1);

    const auto has_username = !String::IsNullOrEmpty(username);
    const auto has_password = !String::IsNullOrEmpty(password);
    if (has_username != has_password)
        return static_cast<IntPtr>(-1);

    auto protocols_mx = supported_protocols_mx::both;
    switch (protocols)
    {
    case SupportedProtocolsEnum::TCP:
        protocols_mx = supported_protocols_mx::tcp;
        break;
    case SupportedProtocolsEnum::UDP:
        protocols_mx = supported_protocols_mx::udp;
        break;
    default:
        break;
    }

    auto address_families_mx = supported_address_families_mx::both;
    switch (addressFamilies)
    {
    case SupportedAddressFamiliesEnum::IPv4:
        address_families_mx = supported_address_families_mx::ipv4;
        break;
    case SupportedAddressFamiliesEnum::IPv6:
        address_families_mx = supported_address_families_mx::ipv6;
        break;
    default:
        break;
    }

    auto transport_mx = socks5_transport_mx::tcp;
    switch (transport)
    {
    case Socks5TransportEnum::TLS:
        transport_mx = socks5_transport_mx::tls;
        break;
    default:
        break;
    }

    const auto tls_server_name_mx = tlsServerName != nullptr
        ? msclr::interop::marshal_as<std::string>(tlsServerName)
        : std::string{};
    const auto tls_pinned_sha256_mx = tlsPinnedSha256 != nullptr
        ? msclr::interop::marshal_as<std::string>(tlsPinnedSha256)
        : std::string{};

    if (has_username && has_password)
    {
        return static_cast<IntPtr>(unmanaged_ptr_->add_socks5_proxy(
            msclr::interop::marshal_as<std::string>(endpoint),
            protocols_mx,
            address_families_mx,
            start,
            msclr::interop::marshal_as<std::string>(username),
            msclr::interop::marshal_as<std::string>(password),
            transport_mx,
            tls_server_name_mx,
            tls_pinned_sha256_mx,
            tlsAllowInvalidCertificate
        ));
    }

    return static_cast<IntPtr>(unmanaged_ptr_->add_socks5_proxy(
        msclr::interop::marshal_as<std::string>(endpoint),
        protocols_mx,
        address_families_mx,
        start,
        "",
        "",
        transport_mx,
        tls_server_name_mx,
        tls_pinned_sha256_mx,
        tlsAllowInvalidCertificate));
}

/// <summary>
/// Adds a SOCKS5 proxy with both IPv4 and IPv6 destinations enabled.
/// </summary>
/// <param name="endpoint">The SOCKS5 proxy endpoint.</param>
/// <param name="username">The username for authentication.</param>
/// <param name="password">The password for authentication.</param>
/// <param name="protocols">The supported protocols.</param>
/// <param name="start">Whether to start the proxy immediately.</param>
/// <returns>A handle to the proxy instance, or -1 on failure.</returns>
IntPtr Socksifier::Socksifier::AddSocks5Proxy(String^ endpoint, String^ username, String^ password,
    SupportedProtocolsEnum protocols, const bool start)
{
    return AddSocks5Proxy(endpoint, username, password, protocols, SupportedAddressFamiliesEnum::BOTH, start);
}

/// <summary>
/// Associates a process name with a specific proxy instance.
/// </summary>
/// <param name="processName">The process name to associate.</param>
/// <param name="proxy">The proxy handle.</param>
/// <returns>True if association was successful, otherwise false.</returns>
bool Socksifier::Socksifier::AssociateProcessNameToProxy(String^ processName, IntPtr proxy)
{
    if (!unmanaged_ptr_)
        return false;
#if _WIN64
    return unmanaged_ptr_->associate_process_name_to_proxy(msclr::interop::marshal_as<std::wstring>(processName),
        proxy.ToInt64());
#else
    return unmanaged_ptr_->associate_process_name_to_proxy(msclr::interop::marshal_as<std::wstring>(processName),
        proxy.ToInt32());
#endif //_WIN64
}

/// <summary>
/// Sets whether descendants of the processes a proxy's application names match use that proxy.
/// </summary>
/// <param name="proxy">The proxy handle.</param>
/// <param name="includeChildren">True to route descendants up to 256 process levels.</param>
/// <returns>True if the setting was applied, otherwise false.</returns>
bool Socksifier::Socksifier::SetIncludeChildren(IntPtr proxy, bool includeChildren)
{
    if (!unmanaged_ptr_)
        return false;
#if _WIN64
    return unmanaged_ptr_->set_include_children(proxy.ToInt64(), includeChildren);
#else
    return unmanaged_ptr_->set_include_children(proxy.ToInt32(), includeChildren);
#endif //_WIN64
}

/// <summary>
/// Excludes a process from being tunnelled by the gateway.
/// </summary>
/// <param name="excludedEntry">The process name to exclude.</param>
/// <returns>True if exclusion was successful, otherwise false.</returns>
bool Socksifier::Socksifier::ExcludeProcessName(String^ excludedEntry)
{
    if (!unmanaged_ptr_) {
        return false;
    }
    return unmanaged_ptr_->exclude_process_name(msclr::interop::marshal_as<std::wstring>(excludedEntry));
}

/// <summary>
/// Configures global DNS routing via the unmanaged core.
/// </summary>
/// <param name="mode">Direct or Proxy.</param>
/// <param name="proxy">Handle of the DNS proxy, or -1 when it is unavailable.</param>
/// <param name="serverOverride">Optional upstream DNS server literal.</param>
/// <returns>True when the configuration was applied as requested, otherwise false.</returns>
bool Socksifier::Socksifier::SetDnsRouting(const DnsRoutingModeEnum mode, IntPtr proxy, String^ serverOverride)
{
    if (!unmanaged_ptr_)
        return false;

    const auto mode_mx = mode == DnsRoutingModeEnum::Proxy
        ? dns_routing_mode_mx::proxy
        : dns_routing_mode_mx::direct;
    const auto server_override_mx = String::IsNullOrWhiteSpace(serverOverride)
        ? std::string{}
        : msclr::interop::marshal_as<std::string>(serverOverride->Trim());

#if _WIN64
    return unmanaged_ptr_->set_dns_routing(mode_mx, static_cast<LONG_PTR>(proxy.ToInt64()), server_override_mx);
#else
    return unmanaged_ptr_->set_dns_routing(mode_mx, static_cast<LONG_PTR>(proxy.ToInt32()), server_override_mx);
#endif //_WIN64
}
