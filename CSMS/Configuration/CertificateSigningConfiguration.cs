/*
 * Copyright (c) 2014-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of CSMS <https://github.com/OpenChargingCloud/CSMS>
 *
 * Licensed under the Affero GPL license, Version 3.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.gnu.org/licenses/agpl.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#region Usings

using System.Diagnostics.CodeAnalysis;
using System.Net;

using Newtonsoft.Json.Linq;

#endregion

namespace cloud.charging.open.CSMS.Configuration
{

    /// <summary>
    /// The "certificateSigning" section of the configuration file: where the
    /// CSR of a charging station's SignCertificate request goes - the EST
    /// server of a PKI, RFC 7030, one for each kind of certificate - and what
    /// this CSMS signs in there with.
    /// </summary>
    /// <remarks>
    /// <code>
    /// "certificateSigning": {
    ///   "chargingStationCertificate": "https://pki.example.org/.well-known/est/stations",
    ///   "v2gCertificate":             "https://pki.example.org/.well-known/est/secc",
    ///   "chargingTicketCertificate":  "https://pki.example.org/.well-known/est/tickets",
    ///   "apiKey":                     "...",
    ///   "renewDaysBefore":            30,
    ///   "ocspResponders":             [ "http://ocsp.example.com/" ]
    /// }
    /// </code>
    /// <para>
    /// An address is where EST is, with its label where it has one: the CSR
    /// goes to its "simpleenroll", and the CAs above the certificate come
    /// from its "cacerts". An address of ws://, wss:// or ssh:// is a
    /// connection of this CSMS to its PKI instead - one of the type "PKI" with
    /// that URL -, and its fragment the label of EST the PKI signs at:
    /// "wss://pki.example.org:2364/csms-01#stations". The CSR goes over that
    /// connection with SignCertificate, in the messages of a PKI, signed in as
    /// the connection signs in; no API key is needed there.
    /// A kind of certificate without one is not signed:
    /// the station is told so. The API key is that of an account of the PKI
    /// that may sign certificates of servers and clients - the "registrar"
    /// role of the PKI - and goes over HTTPS only, or to the loopback address.
    /// </para>
    /// <para>
    /// A certificate this CSMS knows of - one it had signed and the station
    /// took, or one a station signed in with - is renewed "renewDaysBefore"
    /// days before it runs out: the station is asked with TriggerMessage for a
    /// SignCertificate of that kind. 0 for never; 30 where nothing is said.
    /// </para>
    /// <para>
    /// A station's GetCertificateStatus is sent on to the OCSP responder it
    /// names where that is on the host of one of the EST servers - at its port,
    /// or at 80 or 443 - or begins with one of "ocspResponders": this CSMS asks
    /// nowhere else on a station's word.
    /// </para>
    /// <para>
    /// Null is "the file does not say", as in every section: what is missing
    /// keeps whatever this CSMS had.
    /// </para>
    /// </remarks>
    /// <param name="ChargingStationCertificate">The EST server a charging station's own certificate - its TLS client certificate towards this CSMS - is signed at; null for none.</param>
    /// <param name="V2GCertificate">The EST server a charging station's SECC certificate of ISO 15118-2 is signed at; null for none.</param>
    /// <param name="APIKey">The API key this CSMS signs in to the PKI with; null for none.</param>
    /// <param name="RenewDaysBefore">How many days before a station's certificate runs out the station is asked for a new one; 0 for never, null for the default.</param>
    /// <param name="OCSPResponders">The OCSP responders a station may have asked through this CSMS, beside those on the host of an EST server; null for none.</param>
    /// <param name="ChargingTicketCertificate">The EST server the certificate of a charging station's station key is signed at - the key it signs its challenge to an app with, before the app hands it a charging ticket; null for none. It needs digitalSignature, and is no certificate to sign in with: a label of its own at the PKI, below the CPO's root.</param>
    public sealed record CertificateSigningConfiguration(Uri?                  ChargingStationCertificate   = null,
                                                         Uri?                  V2GCertificate               = null,
                                                         String?               APIKey                       = null,
                                                         Int32?                RenewDaysBefore              = null,
                                                         IReadOnlyList<Uri>?   OCSPResponders               = null,
                                                         Uri?                  ChargingTicketCertificate    = null)
    {

        #region Data

        /// <summary>
        /// The name of this section in the configuration file.
        /// </summary>
        public const String  SectionName     = "certificateSigning";

        /// <summary>
        /// The longest an API key may be written.
        /// </summary>
        public const Int32   MaxAPIKeyLength = 256;

        /// <summary>
        /// How many days before a station's certificate runs out it is renewed,
        /// where nothing is said.
        /// </summary>
        public const Int32   DefaultRenewDaysBefore = 30;

        /// <summary>
        /// The most days before it runs out a certificate may be renewed: a
        /// year, beyond which every certificate would be renewed every day.
        /// </summary>
        public const Int32   MaxRenewDaysBefore     = 365;

        /// <summary>
        /// The most OCSP responders that may be named.
        /// </summary>
        public const Int32   MaxOCSPResponders      = 16;

        #endregion

        #region Properties

        /// <summary>
        /// Whether any kind of certificate is signed at all.
        /// </summary>
        public Boolean Signs
            => ChargingStationCertificate is not null || V2GCertificate is not null || ChargingTicketCertificate is not null;

        /// <summary>
        /// How long before a station's certificate runs out it is renewed;
        /// zero for never.
        /// </summary>
        public TimeSpan RenewBefore
            => TimeSpan.FromDays(RenewDaysBefore ?? DefaultRenewDaysBefore);

        /// <summary>
        /// The EST server where a kind of certificate is signed, or null.
        /// </summary>
        public Uri? ESTFor(String CertificateType)

            => CertificateType switch {
                   "ChargingStationCertificate"  => ChargingStationCertificate,
                   "V2GCertificate"              => V2GCertificate,
                   "ChargingTicketCertificate"   => ChargingTicketCertificate,
                   _                             => null
               };

        /// <summary>
        /// Whether a station may have the OCSP responder at the given address
        /// asked through this CSMS: one on the host of an EST server - at its
        /// port, or at the ports of HTTP and HTTPS - or one of those named.
        /// </summary>
        public Boolean MayAsk(Uri Responder)
        {

            if (!Responder.IsAbsoluteUri ||
                Responder.Scheme is not ("http" or "https") ||
                !String.IsNullOrEmpty(Responder.UserInfo))
            {
                return false;
            }

            foreach (var est in new[] { ChargingStationCertificate, V2GCertificate, ChargingTicketCertificate }.OfType<Uri>().Where(address => !IsConnection(address)))
                if (String.Equals(est.Host, Responder.Host, StringComparison.OrdinalIgnoreCase) &&
                    (Responder.Port == est.Port || Responder.Port is 80 or 443))
                {
                    return true;
                }

            var asked = Responder.GetLeftPart(UriPartial.Path);

            return (OCSPResponders ?? []).Any(named => {
                       var prefix = named.GetLeftPart(UriPartial.Path);
                       return String.Equals(named.GetLeftPart(UriPartial.Authority), Responder.GetLeftPart(UriPartial.Authority), StringComparison.OrdinalIgnoreCase) &&
                              (asked == prefix || asked.StartsWith(prefix.EndsWith('/') ? prefix : prefix + "/", StringComparison.Ordinal));
                   });

        }

        #endregion


        #region (static) TryParse(JSON, out Configuration, out Error)

        /// <summary>
        /// The "certificateSigning" section, or the one sentence that says
        /// what is wrong with it.
        /// </summary>
        public static Boolean TryParse(JObject                                                    JSON,
                                       [NotNullWhen(true)]  out CertificateSigningConfiguration?  Configuration,
                                       [NotNullWhen(false)] out String?                           Error)
        {

            Configuration  = null;
            Error          = null;

            if (!TryReadAddress(JSON, "chargingStationCertificate", out var chargingStation, out Error) ||
                !TryReadAddress(JSON, "v2gCertificate",             out var v2g,             out Error) ||
                !TryReadAddress(JSON, "chargingTicketCertificate",  out var chargingTicket,  out Error))
            {
                return false;
            }

            String? apiKey = null;

            if (JSON["apiKey"] is JToken apiKeyToken && apiKeyToken.Type != JTokenType.Null)
            {

                apiKey = apiKeyToken.Type == JTokenType.String ? apiKeyToken.Value<String>()?.Trim() : null;

                if (String.IsNullOrEmpty(apiKey) || apiKey.Length > MaxAPIKeyLength || apiKey.Any(character => Char.IsWhiteSpace(character) || Char.IsControl(character)))
                {
                    Error = $"'{SectionName}.apiKey' is an API key of the PKI: 1 to {MaxAPIKeyLength} characters, none of them a space.";
                    return false;
                }

            }

            Int32? renewDaysBefore = null;

            if (JSON["renewDaysBefore"] is JToken renewToken && renewToken.Type != JTokenType.Null)
            {

                if (renewToken.Type != JTokenType.Integer ||
                    renewToken.Value<Int64>() is var days && (days < 0 || days > MaxRenewDaysBefore))
                {
                    Error = $"'{SectionName}.renewDaysBefore' is how many days before a station's certificate runs out it is renewed: 0 for never, up to {MaxRenewDaysBefore}.";
                    return false;
                }

                renewDaysBefore = (Int32) renewToken.Value<Int64>();

            }

            List<Uri>? ocspResponders = null;

            if (JSON["ocspResponders"] is JToken respondersToken && respondersToken.Type != JTokenType.Null)
            {

                var wrong = $"'{SectionName}.ocspResponders' is a list of up to {MaxOCSPResponders} addresses of OCSP responders, as http://ocsp.example.com/.";

                if (respondersToken is not JArray responders || responders.Count > MaxOCSPResponders)
                {
                    Error = wrong;
                    return false;
                }

                ocspResponders = [];

                foreach (var responder in responders)
                {

                    var text = responder.Type == JTokenType.String ? responder.Value<String>()?.Trim() : null;

                    if (String.IsNullOrEmpty(text) ||
                        !Uri.TryCreate(text, UriKind.Absolute, out var address) ||
                        address.Scheme is not ("https" or "http") ||
                        !String.IsNullOrEmpty(address.UserInfo) ||
                        !String.IsNullOrEmpty(address.Query) ||
                        !String.IsNullOrEmpty(address.Fragment))
                    {
                        Error = wrong;
                        return false;
                    }

                    if (!ocspResponders.Contains(address))
                        ocspResponders.Add(address);

                }

            }

            Configuration = new CertificateSigningConfiguration(chargingStation, v2g, apiKey, renewDaysBefore, ocspResponders, chargingTicket);
            return true;

        }

        #endregion

        #region (static) TryReadAddress(JSON, Name, out Address, out Error)

        /// <summary>
        /// The address of an EST server: absolute, http or https - and http
        /// only on the loopback address, where an API key travels nowhere.
        /// </summary>
        private static Boolean TryReadAddress(JObject                           JSON,
                                              String                            Name,
                                              out Uri?                          Address,
                                              [NotNullWhen(false)] out String?  Error)
        {

            Address  = null;
            Error    = null;

            if (JSON[Name] is not JToken token || token.Type == JTokenType.Null)
                return true;

            var text = token.Type == JTokenType.String ? token.Value<String>()?.Trim() : null;

            if (String.IsNullOrEmpty(text) ||
                !Uri.TryCreate(text, UriKind.Absolute, out var address) ||
                address.Scheme is not ("https" or "http" or "ws" or "wss" or "ssh") ||
                !String.IsNullOrEmpty(address.Query) ||
                (!IsConnection(address) && !String.IsNullOrEmpty(address.Fragment)))
            {
                Error = $"'{SectionName}.{Name}' is the address of an EST server, as https://pki.example.org/.well-known/est/<label> - " +
                        "or the URL of a connection of this CSMS to its PKI, with the label after '#', as wss://pki.example.org:2364/csms-01#<label>.";
                return false;
            }

            // A connection: kept as it is written, with its label. Whether it is
            // encrypted is what the connection says, and it is checked there.
            if (IsConnection(address))
            {

                if (LabelOf(address) is String label && (label.Length > 64 || label.Any(character => !Char.IsAsciiLetterOrDigit(character) && character is not ('-' or '_'))))
                {
                    Error = $"'{SectionName}.{Name}': '{label}' is no label of EST: letters, digits, '-' and '_', at most 64.";
                    return false;
                }

                Address = address;
                return true;

            }

            if (address.Scheme == "http" && !IsLoopback(address))
            {
                Error = $"'{SectionName}.{Name}' is an address of plain HTTP, and the API key of this CSMS - and the certificates of its stations - would travel over it in the clear: " +
                        "HTTPS, or the loopback address.";
                return false;
            }

            Address = new Uri(address.GetLeftPart(UriPartial.Path).TrimEnd('/'));
            return true;

        }

        /// <summary>
        /// Whether an address is a connection of this CSMS to its PKI - ws://,
        /// wss:// or ssh:// - rather than an EST server.
        /// </summary>
        public static Boolean IsConnection(Uri Address)

            => Address.Scheme is "ws" or "wss" or "ssh";

        /// <summary>
        /// The URL of the connection an address is, without its label: what the
        /// connection of the type "PKI" is written down with.
        /// </summary>
        public static String ConnectionURLOf(Uri Address)

            => Address.GetLeftPart(UriPartial.Path).TrimEnd('/');

        /// <summary>
        /// The label of EST the address of a connection names after its '#', or
        /// null where it names none.
        /// </summary>
        public static String? LabelOf(Uri Address)

            => Address.Fragment.TrimStart('#') is { Length: > 0 } label
                   ? Uri.UnescapeDataString(label)
                   : null;

        /// <summary>
        /// Whether an address is on this machine.
        /// </summary>
        public static Boolean IsLoopback(Uri Address)

            => Address.IsLoopback ||
               (IPAddress.TryParse(Address.Host.Trim('[', ']'), out var ip) && IPAddress.IsLoopback(ip));

        #endregion

        #region Merge(Update)

        /// <summary>
        /// This section with what an update says - where it says anything.
        /// </summary>
        /// <remarks>
        /// An update cannot say "none" with null, which is "it does not say";
        /// see <see cref="Without"/> for that.
        /// </remarks>
        public CertificateSigningConfiguration Merge(CertificateSigningConfiguration Update)

            => new (Update.ChargingStationCertificate ?? ChargingStationCertificate,
                    Update.V2GCertificate             ?? V2GCertificate,
                    Update.APIKey                     ?? APIKey,
                    Update.RenewDaysBefore            ?? RenewDaysBefore,
                    Update.OCSPResponders             ?? OCSPResponders,
                    Update.ChargingTicketCertificate  ?? ChargingTicketCertificate);

        /// <summary>
        /// This section without what the given names of it say: what a JSON
        /// update sets to null.
        /// </summary>
        public CertificateSigningConfiguration Without(IEnumerable<String> Names)
        {

            var names = new HashSet<String>(Names, StringComparer.Ordinal);

            return new (names.Contains("chargingStationCertificate") ? null : ChargingStationCertificate,
                        names.Contains("v2gCertificate")             ? null : V2GCertificate,
                        names.Contains("apiKey")                     ? null : APIKey,
                        names.Contains("renewDaysBefore")            ? null : RenewDaysBefore,
                        names.Contains("ocspResponders")             ? null : OCSPResponders,
                        names.Contains("chargingTicketCertificate")  ? null : ChargingTicketCertificate);

        }

        #endregion

        #region ToJSON(WithAPIKey = true)

        /// <summary>
        /// The section as it is written to the file - and, without its API key,
        /// as the JSON API shows it, with "apiKey" only saying whether there
        /// is one.
        /// </summary>
        public JObject ToJSON(Boolean WithAPIKey = true)
        {

            var json = new JObject();

            // As it was written: a connection's URL keeps its own form, which
            // its connection of the type "PKI" has as well.
            if (ChargingStationCertificate is not null)  json.Add("chargingStationCertificate", ChargingStationCertificate.OriginalString);
            if (V2GCertificate             is not null)  json.Add("v2gCertificate",             V2GCertificate.OriginalString);
            if (ChargingTicketCertificate  is not null)  json.Add("chargingTicketCertificate",  ChargingTicketCertificate.OriginalString);

            if (RenewDaysBefore            is not null)  json.Add("renewDaysBefore",            RenewDaysBefore.Value);
            if (OCSPResponders             is not null)  json.Add("ocspResponders",             new JArray(OCSPResponders.Select(responder => responder.ToString())));

            if (WithAPIKey)
            {
                if (APIKey is not null)
                    json.Add("apiKey", APIKey);
            }
            else
                json.Add("apiKey", APIKey is not null);

            return json;

        }

        #endregion

        #region (override) ToString()

        public override String ToString()

            => Signs
                   ? String.Join(" and ", new[] {
                                              ChargingStationCertificate is not null ? $"charging station certificates at {ChargingStationCertificate}" : null,
                                              V2GCertificate             is not null ? $"V2G certificates at {V2GCertificate}"                          : null,
                                              ChargingTicketCertificate  is not null ? $"charging ticket certificates at {ChargingTicketCertificate}"   : null
                                          }.OfType<String>()) +
                     (APIKey is null ? ", signed in with no API key" : "") +
                     (RenewBefore > TimeSpan.Zero ? $", renewed {RenewBefore.TotalDays:0} days before they run out" : ", never renewed by this CSMS")
                   : "no certificates signed for charging stations";

        #endregion

    }

}
