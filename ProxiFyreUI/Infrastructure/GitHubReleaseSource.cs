using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Security.Authentication;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace ProxiFyreUI.Infrastructure
{
    internal interface IReleaseSource : IDisposable
    {
        /// <summary>
        /// Returns the version of the latest published release. Throws
        /// <see cref="UpdateCheckException"/> with a message for the user when it cannot be
        /// determined, and <see cref="OperationCanceledException"/> when canceled.
        /// </summary>
        Task<Version> GetLatestVersionAsync(CancellationToken cancellationToken);
    }

    internal sealed class UpdateCheckException : Exception
    {
        internal UpdateCheckException(string message, Exception innerException = null)
            : base(message, innerException)
        {
        }
    }

    /// <summary>
    /// Asks the public GitHub API for the latest ProxiFyre release. This is the only network
    /// request the GUI makes. It is anonymous: no cookies, credentials, version, or identifier are
    /// sent. The response is untrusted input, and only the version number is taken from it.
    /// </summary>
    internal sealed class GitHubReleaseSource : IReleaseSource
    {
        // GitHub's "latest" is the newest release that is neither a draft nor a prerelease.
        internal const string LatestReleaseUrl =
            "https://api.github.com/repos/wiresock/proxifyre/releases/latest";

        internal const int MaximumResponseBytes = 1024 * 1024;

        private readonly HttpClient _client;

        internal GitHubReleaseSource()
            : this(CreateHandler(), TimeSpan.FromSeconds(30))
        {
        }

        internal GitHubReleaseSource(HttpMessageHandler handler, TimeSpan timeout)
        {
            // The timeout and the size limit cover the whole response, because GetAsync buffers it.
            _client = new HttpClient(handler, true)
            {
                Timeout = timeout,
                MaxResponseContentBufferSize = MaximumResponseBytes
            };
            // GitHub refuses requests without a User-Agent.
            _client.DefaultRequestHeaders.Add("User-Agent", "ProxiFyreUI");
            _client.DefaultRequestHeaders.Add("Accept", "application/vnd.github+json");
            // No X-GitHub-Api-Version: GitHub answers 410 to a version it has retired, which would
            // end the check in every installed copy. Without it the oldest supported one is used.
        }

        internal static HttpClientHandler CreateHandler()
        {
            return new HttpClientHandler
            {
                // GitHub requires TLS 1.2. The managed assembly is started by a native host, so the
                // .NET Framework default could still be an older protocol, and on Windows 7 the
                // system default is TLS 1.0.
                SslProtocols = SslProtocols.Tls12,
                // The request goes to api.github.com and nowhere else.
                AllowAutoRedirect = false,
                UseCookies = false
            };
        }

        public async Task<Version> GetLatestVersionAsync(CancellationToken cancellationToken)
        {
            try
            {
                // .NET Framework may detect the system proxy synchronously before the request
                // becomes asynchronous. Task.Run keeps that off the UI thread.
                using (var response = await Task.Run(
                    () => _client.GetAsync(LatestReleaseUrl, cancellationToken),
                    cancellationToken).ConfigureAwait(false))
                {
                    if (response.StatusCode != HttpStatusCode.OK)
                        throw new UpdateCheckException(DescribeStatus(response.StatusCode));
                    return ParseLatestVersion(
                        await response.Content.ReadAsStringAsync().ConfigureAwait(false));
                }
            }
            catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
            {
                // HttpClient reports its own timeout as a cancellation.
                throw new UpdateCheckException("GitHub did not answer in time.", ex);
            }
            catch (HttpRequestException ex)
            {
                cancellationToken.ThrowIfCancellationRequested();
                throw new UpdateCheckException(
                    "GitHub could not be reached: " + ex.GetBaseException().Message, ex);
            }
        }

        internal static Version ParseLatestVersion(string json)
        {
            Dictionary<string, object> release;
            try
            {
                release = new JavaScriptSerializer { MaxJsonLength = MaximumResponseBytes }
                    .DeserializeObject(json) as Dictionary<string, object>;
            }
            catch (Exception ex) when (ex is ArgumentException || ex is InvalidOperationException)
            {
                throw new UpdateCheckException("GitHub returned an unexpected answer.", ex);
            }

            object tag = null;
            Version version;
            if (release == null || IsTrue(release, "draft") || IsTrue(release, "prerelease") ||
                !release.TryGetValue("tag_name", out tag) ||
                !ReleaseVersion.TryParseTag(tag as string, out version))
                throw new UpdateCheckException("GitHub returned an unexpected answer.");
            return version;
        }

        public void Dispose() => _client.Dispose();

        private static bool IsTrue(IDictionary<string, object> values, string name)
        {
            object value;
            return values.TryGetValue(name, out value) && value is bool && (bool)value;
        }

        private static string DescribeStatus(HttpStatusCode statusCode)
        {
            // GitHub limits anonymous requests per public IP address, which many users can share.
            if (statusCode == HttpStatusCode.Forbidden || (int)statusCode == 429)
                return "GitHub refused the request, probably because too many were sent from this " +
                       "network. Try again later.";
            return "GitHub answered with HTTP status " + (int)statusCode + ".";
        }
    }
}
