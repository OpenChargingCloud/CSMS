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
using System.Text.RegularExpressions;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

using cloud.charging.open.protocols.OCPI;
using cloud.charging.open.protocols.WWCP.NetworkingNode;
using cloud.charging.open.protocols.WWCP.Node.Configuration;


#endregion

namespace cloud.charging.open.CSMS.Configuration
{

    /// <summary>
    /// The page somebody without a card or a contract pays at: the other end
    /// of the QR code a charging station shows - see CSMS.WebPayments.cs and
    /// docs/WebPayment-Concept.md in CSMSCLI.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Off unless the file says otherwise.</b> It is a server without a
    /// sign-in, meant to be reached from the street, and a CSMS that nobody
    /// configured for it has no business opening one.
    /// </para>
    /// <para>
    /// <b>Read from the file and never written over HTTP, and there is no page
    /// for it.</b> The shared secret of each station is what makes a code on a
    /// display worth anything, and a CSMS that hands it to a browser has given
    /// it to whoever took over the browser. It is kept as the charging station
    /// keeps its own half of it: changing it is editing the file and starting
    /// again.
    /// </para>
    /// </remarks>
    /// <param name="Enabled">Whether the web payment server listens at all.</param>
    /// <param name="Address">The interface it listens on; the web interface's by default.</param>
    /// <param name="Port">The TCP port it listens on; <see cref="DefaultPort"/> by default.</param>
    /// <param name="PublicBaseURL">Where a phone reaches it, as the stations' URL templates say it - behind a reverse proxy, as a rule.</param>
    /// <param name="Stations">The stations that take web payments, each under its public name.</param>
    /// <param name="PaymentProvider">Who takes the money: <see cref="FakeProvider"/> for the test bench, or nobody - and then the page shows the price and sells nothing.</param>
    /// <param name="HoldAmount">How much is held before a charge starts, in the tariff's currency; the station is told to stop before it costs more. <see cref="DefaultHoldAmount"/> by default.</param>
    /// <param name="PaymentTimeout">How long the payment provider is given, and the station told to keep the EVSE for it. <see cref="DefaultPaymentTimeout"/> by default.</param>
    /// <param name="Issuer">Who sells the charge, as the receipt names them: with it, the receipt is an invoice of a small amount (§ 33 UStDV).</param>
    /// <param name="EVTaler">Paying in steps with GNU Taler (EV Taler) on the page, where the file sets it up.</param>
    public sealed record WebPaymentsConfiguration(Boolean?                                Enabled          = null,
                                                  IPAddress?                              Address          = null,
                                                  IPPort?                                 Port             = null,
                                                  URL?                                    PublicBaseURL    = null,
                                                  IReadOnlyList<WebPaymentStation>?       Stations         = null,
                                                  String?                                 PaymentProvider  = null,
                                                  Decimal?                                HoldAmount       = null,
                                                  TimeSpan?                               PaymentTimeout   = null,
                                                  WebPaymentIssuer?                       Issuer           = null,
                                                  EVTalerConfiguration?                   EVTaler          = null)
    {

        #region Data

        /// <summary>
        /// The name of this section in the configuration file.
        /// </summary>
        public const String  SectionName  = "webPayments";

        /// <summary>
        /// The most stations one file may name.
        /// </summary>
        public const Int32   MaxStations  = 10_000;

        /// <summary>
        /// The port the web payment server listens on, where the file names
        /// none: the one after the charging stations' (2352). A charging
        /// station uses 2348 and 2349, a local controller 2350.
        /// </summary>
        public static readonly IPPort    DefaultPort            = IPPort.Parse(2353);

        /// <summary>
        /// The payment provider that takes no money: a page of this server
        /// that asks whoever pays whether the payment went through. For the
        /// test bench and the tests, never for a station on the street.
        /// </summary>
        public const           String    FakeProvider           = "fake";

        /// <summary>
        /// How much is held before a charge starts, where the file says
        /// nothing: enough for a long charge at a fast charger.
        /// </summary>
        public const           Decimal   DefaultHoldAmount      = 50m;

        /// <summary>
        /// The least and the most that may be held.
        /// </summary>
        public const           Double    MinimumHoldAmount      = 1;
        public const           Double    MaximumHoldAmount      = 1000;

        /// <summary>
        /// The most that may be held where the receipts name an issuer, and so
        /// are invoices of a small amount (§ 33 UStDV).
        /// </summary>
        public const           Decimal   MaximumInvoicedHold    = 250m;

        /// <summary>
        /// How long the payment provider is given, where the file says
        /// nothing.
        /// </summary>
        public static readonly TimeSpan  DefaultPaymentTimeout  = TimeSpan.FromMinutes(5);

        /// <summary>
        /// The least and the most it may be given.
        /// </summary>
        public static readonly TimeSpan  MinimumPaymentTimeout  = TimeSpan.FromSeconds(10);
        public static readonly TimeSpan  MaximumPaymentTimeout  = TimeSpan.FromMinutes(30);

        #endregion

        #region Properties

        /// <summary>
        /// Whether this section says anything at all.
        /// </summary>
        public Boolean IsEmpty
            => Enabled is null && Address is null && Port is null && PublicBaseURL is null && Stations is null &&
               PaymentProvider is null && HoldAmount is null && PaymentTimeout is null && Issuer is null && EVTaler is null;

        /// <summary>
        /// The stations this section names; none, where it names none.
        /// </summary>
        public IReadOnlyList<WebPaymentStation>  StationsOrNone
            => Stations ?? [];

        /// <summary>
        /// How much is held before a charge starts.
        /// </summary>
        public Decimal   Hold
            => HoldAmount     ?? DefaultHoldAmount;

        /// <summary>
        /// How long the payment provider is given.
        /// </summary>
        public TimeSpan  Timeout
            => PaymentTimeout ?? DefaultPaymentTimeout;

        #endregion


        #region (static) TryParse(JSON, out Configuration, out Error)

        /// <summary>
        /// The web payments section of the configuration file, or the one
        /// sentence that says what is wrong with it.
        /// </summary>
        public static Boolean TryParse(JObject                                            JSON,
                                       [NotNullWhen(true)]  out WebPaymentsConfiguration? Configuration,
                                       [NotNullWhen(false)] out String?                   Error)
        {

            Configuration = null;

            if (!ConfigurationReader.TryReadBoolean(JSON, "enabled",        SectionName,       out var enabled,        out Error) ||
                !ConfigurationReader.TryReadPort   (JSON, "port",           SectionName,       out var port,           out Error) ||
                !ConfigurationReader.TryReadString (JSON, "address",        SectionName, 45,   out var addressText,    out Error) ||
                !ConfigurationReader.TryReadString (JSON, "publicBaseURL",  SectionName, 512,  out var baseURLText,    out Error) ||
                !ConfigurationReader.TryReadString (JSON, "paymentProvider", SectionName, 32,  out var provider,       out Error) ||
                !ConfigurationReader.TryReadNumber (JSON, "holdAmount",     SectionName,
                                                    MinimumHoldAmount,
                                                    MaximumHoldAmount,
                                                    out var holdAmount,     out Error) ||
                !ConfigurationReader.TryReadSeconds(JSON, "paymentTimeoutSeconds", SectionName,
                                                    MinimumPaymentTimeout.TotalSeconds,
                                                    MaximumPaymentTimeout.TotalSeconds,
                                                    out var paymentTimeout, out Error))
            {
                return false;
            }

            // Only the one that takes no money, so far: a provider this CSMS
            // does not know would be a page that sells nothing - or, worse, a
            // typing mistake that sells for free.
            if (provider is not null && provider != FakeProvider)
            {
                Error = $"'{SectionName}.paymentProvider' must be \"{FakeProvider}\" - the only one there is so far - or left out.";
                return false;
            }

            #region Address

            IPAddress? address = null;

            if (addressText is not null && (address = IPAddress.TryParse(addressText)) is null)
            {
                Error = $"'{SectionName}.address' must be an IP address, e.g. \"0.0.0.0\" for every interface.";
                return false;
            }

            #endregion

            #region PublicBaseURL

            URL? publicBaseURL = null;

            if (baseURLText is not null)
            {

                if (!URL.TryParse(baseURLText, out var url) ||
                    !(baseURLText.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ||
                      baseURLText.StartsWith("http://",  StringComparison.OrdinalIgnoreCase)))
                {
                    Error = $"'{SectionName}.publicBaseURL' must be an http(s) URL, e.g. \"https://pay.example.org\".";
                    return false;
                }

                publicBaseURL = url;

            }

            #endregion

            #region Issuer

            WebPaymentIssuer? issuer = null;

            if (JSON["issuer"] is JToken issuerToken && issuerToken.Type != JTokenType.Null)
            {

                if (issuerToken is not JObject issuerJSON)
                {
                    Error = $"'{SectionName}.issuer' must be a JSON object.";
                    return false;
                }

                if (!WebPaymentIssuer.TryParse(issuerJSON, $"{SectionName}.issuer", out issuer, out Error))
                    return false;

            }

            #endregion

            #region EVTaler

            EVTalerConfiguration? evTaler = null;

            if (JSON["evTaler"] is JToken evTalerToken && evTalerToken.Type != JTokenType.Null)
            {

                if (evTalerToken is not JObject evTalerJSON)
                {
                    Error = $"'{SectionName}.evTaler' must be a JSON object.";
                    return false;
                }

                if (!EVTalerConfiguration.TryParse(evTalerJSON, $"{SectionName}.evTaler", out evTaler, out Error))
                    return false;

            }

            #endregion

            #region Stations

            List<WebPaymentStation>? stations = null;

            if (JSON["stations"] is JToken stationsToken && stationsToken.Type != JTokenType.Null)
            {

                if (stationsToken is not JArray stationsArray)
                {
                    Error = $"'{SectionName}.stations' must be a JSON array.";
                    return false;
                }

                if (stationsArray.Count > MaxStations)
                {
                    Error = $"'{SectionName}.stations' may name at most {MaxStations} stations.";
                    return false;
                }

                stations = [];

                for (var i = 0; i < stationsArray.Count; i++)
                {

                    var where = $"{SectionName}.stations[{i}]";

                    if (stationsArray[i] is not JObject stationJSON)
                    {
                        Error = $"'{where}' must be a JSON object.";
                        return false;
                    }

                    if (!WebPaymentStation.TryParse(stationJSON, where, out var station, out Error))
                        return false;

                    // Both are what a station is found by - the one from the
                    // URL a phone opened, the other from the station's
                    // connection - so neither may stand for two of them.
                    if (stations.Any(other => String.Equals(other.PayId, station.PayId, StringComparison.OrdinalIgnoreCase)))
                    {
                        Error = $"'{where}.payId' \"{station.PayId}\" is named twice.";
                        return false;
                    }

                    if (stations.Any(other => other.Station == station.Station))
                    {
                        Error = $"'{where}.station' \"{station.Station}\" is named twice.";
                        return false;
                    }

                    stations.Add(station);

                }

            }

            #endregion

            // A receipt is an invoice of a small amount up to 250 EUR gross
            // only (§ 33 UStDV); more than that needs the buyer's name, which
            // a page without a sign-in does not have.
            if (issuer is not null && holdAmount > (Double) MaximumInvoicedHold)
            {
                Error = $"'{SectionName}.holdAmount' may be at most {MaximumInvoicedHold} where '{SectionName}.issuer' is set: a receipt of more is no invoice of a small amount (§ 33 UStDV).";
                return false;
            }

            Configuration = new WebPaymentsConfiguration(enabled, address, port, publicBaseURL, stations,
                                                         provider,
                                                         holdAmount.HasValue ? Math.Round((Decimal) holdAmount.Value, 2) : null,
                                                         paymentTimeout,
                                                         issuer,
                                                         evTaler);
            return true;

        }

        #endregion

        #region ToJSON()

        /// <summary>
        /// The section as it is written to the file - with the shared secrets,
        /// because the file is where they belong. Nothing in the HTTP API
        /// calls this.
        /// </summary>
        public JObject ToJSON()
        {

            var json = new JObject();

            if (Enabled.HasValue)         json.Add("enabled",        Enabled.Value);
            if (Address is not null)      json.Add("address",        Address.ToString());
            if (Port.HasValue)            json.Add("port",           Port.Value.ToUInt16());
            if (PublicBaseURL.HasValue)   json.Add("publicBaseURL",  PublicBaseURL.Value.ToString());
            if (Stations is not null)     json.Add("stations",       new JArray(Stations.Select(station => station.ToJSON())));
            if (PaymentProvider is not null) json.Add("paymentProvider",       PaymentProvider);
            if (HoldAmount.HasValue)      json.Add("holdAmount",     HoldAmount.Value);
            if (PaymentTimeout.HasValue)  json.Add("paymentTimeoutSeconds", Math.Round(PaymentTimeout.Value.TotalSeconds, 3));
            if (Issuer is not null)       json.Add("issuer",         Issuer.ToJSON());
            if (EVTaler is not null)      json.Add("evTaler",        EVTaler.ToJSON());

            return json;

        }

        #endregion

        #region (override) ToString()

        /// <summary>
        /// What the log says of it: never a secret.
        /// </summary>
        public override String ToString()

            => Enabled == true
                   ? $"web payments on port {(Port ?? DefaultPort).ToUInt16()} for {StationsOrNone.Count} station(s)" +
                     (PaymentProvider is not null ? $", paid through '{PaymentProvider}'" : ", without a payment provider") +
                     (EVTaler is not null ? $", and {EVTaler}" : "")
                   : "web payments switched off";

        #endregion

    }


    /// <summary>
    /// Who sells the charges paid for on the page, as their receipts name
    /// them.
    /// </summary>
    /// <param name="Name">The full name of the business.</param>
    /// <param name="Address">Its full address, one line each, separated by line breaks.</param>
    /// <param name="VATId">Its VAT identification number, where it has one.</param>
    public sealed record WebPaymentIssuer(String   Name,
                                          String   Address,
                                          String?  VATId)
    {

        public static Boolean TryParse(JObject                                     JSON,
                                       String                                      Where,
                                       [NotNullWhen(true)]  out WebPaymentIssuer?  Issuer,
                                       [NotNullWhen(false)] out String?            Error)
        {

            Issuer = null;

            if (!ConfigurationReader.TryReadString(JSON, "name",     Where, 200,  out var name,     out Error) ||
                !ConfigurationReader.TryReadString(JSON, "address",  Where, 400,  out var address,  out Error) ||
                !ConfigurationReader.TryReadString(JSON, "vatId",    Where, 32,   out var vatId,    out Error))
            {
                return false;
            }

            // A receipt without either is no invoice: better none at all.
            if (String.IsNullOrWhiteSpace(name) || String.IsNullOrWhiteSpace(address))
            {
                Error = $"'{Where}' must have a \"name\" and an \"address\".";
                return false;
            }

            Issuer = new WebPaymentIssuer(name.Trim(), address.Trim(), String.IsNullOrWhiteSpace(vatId) ? null : vatId.Trim());
            return true;

        }

        public JObject ToJSON()
        {

            var json = new JObject(
                           new JProperty("name",     Name),
                           new JProperty("address",  Address)
                       );

            if (VATId is not null)
                json.Add("vatId", VATId);

            return json;

        }

    }


    /// <summary>
    /// A charging station that takes web payments: the name it is known by on
    /// its QR code, the one it connects under, and what the code on its
    /// display is worked out from.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Two names, on purpose.</b> The name a station connects under is also
    /// the login name of its connection. Printed into a QR code, every passer-by
    /// would hold half of what lets a station in. So a QR code carries the
    /// public <c>payId</c> instead - "DE*GEF*E0001" or anything else that says
    /// nothing a passer-by should not know -, and only this file joins the two.
    /// </para>
    /// <para>
    /// <b>The same numbers as the station's.</b> Validity, length and secret
    /// are those of the station's own "webPayments" section and of OCPP 2.1's
    /// WebPaymentsCtrlr, within the same limits; a validity or length not given
    /// is the default both sides fall back to (30 s, 12 characters).
    /// </para>
    /// </remarks>
    /// <param name="PayId">The station's public name, as its URL template writes it.</param>
    /// <param name="Station">The name the station connects under.</param>
    /// <param name="SharedSecret">What this CSMS and the station both know.</param>
    /// <param name="ValidityTime">How long one code is good for.</param>
    /// <param name="TOTPLength">How many characters a code has.</param>
    /// <param name="TariffId">The OCPI tariff of its ad hoc price, where its connectors name none.</param>
    public sealed record WebPaymentStation(String             PayId,
                                           NetworkingNode_Id  Station,
                                           String             SharedSecret,
                                           TimeSpan?          ValidityTime  = null,
                                           Byte?              TOTPLength    = null,
                                           Tariff_Id?         TariffId      = null)
    {

        #region Data

        /// <summary>
        /// What a public name may be made of: what stands in a URL path as it
        /// is, the stars of an EVSE ID among it - and no dot, which would make
        /// a page of the payment page look like a file of its bundle.
        /// </summary>
        public static readonly Regex  PayIdPattern  = new ("^[A-Za-z0-9*_~-]{1,64}$", RegexOptions.CultureInvariant);

        #endregion

        #region Properties

        /// <summary>
        /// How long one code is good for, the default where none was given.
        /// </summary>
        public TimeSpan  Validity
            => ValidityTime ?? WebPaymentLimits.DefaultValidityTime;

        /// <summary>
        /// How many characters a code has, the default where none was given.
        /// </summary>
        public Byte      Length
            => TOTPLength ?? WebPaymentLimits.DefaultLength;

        #endregion


        #region (static) TryParse(JSON, Where, out Station, out Error)

        /// <summary>
        /// One station of the section, or why not.
        /// </summary>
        /// <param name="JSON">Its object.</param>
        /// <param name="Where">Where it is in the file, for the error.</param>
        public static Boolean TryParse(JObject                                     JSON,
                                       String                                      Where,
                                       [NotNullWhen(true)]  out WebPaymentStation? Station,
                                       [NotNullWhen(false)] out String?            Error)
        {

            Station = null;

            if (!ConfigurationReader.TryReadString (JSON, "payId",            Where, 64,   out var payId,        out Error) ||
                !ConfigurationReader.TryReadString (JSON, "station",          Where, 255,  out var stationText,  out Error) ||
                !ConfigurationReader.TryReadString (JSON, "sharedSecret",     Where, WebPaymentLimits.MaximumSharedSecretLength, out var sharedSecret, out Error) ||
                !ConfigurationReader.TryReadString (JSON, "tariffId",         Where, 36,   out var tariffText,   out Error) ||
                !ConfigurationReader.TryReadByte   (JSON, "totpLength",       Where,       out var totpLength,   out Error) ||
                !ConfigurationReader.TryReadSeconds(JSON, "validitySeconds",  Where,
                                                    WebPaymentLimits.MinimumValidityTime.TotalSeconds,
                                                    WebPaymentLimits.MaximumValidityTime.TotalSeconds,
                                                    out var validityTime, out Error))
            {
                return false;
            }

            if (payId is null || !PayIdPattern.IsMatch(payId))
            {
                Error = $"'{Where}.payId' must be 1 to 64 letters, digits or '*', '_', '~', '-', e.g. \"DE*GEF*E0001\".";
                return false;
            }

            if (stationText is null || !NetworkingNode_Id.TryParse(stationText, out var station))
            {
                Error = $"'{Where}.station' must be the name the charging station connects under.";
                return false;
            }

            if (sharedSecret is null || sharedSecret.Length < WebPaymentLimits.MinimumSharedSecretLength)
            {
                Error = $"'{Where}.sharedSecret' must be between {WebPaymentLimits.MinimumSharedSecretLength} " +
                        $"and {WebPaymentLimits.MaximumSharedSecretLength} characters long, as the station's.";
                return false;
            }

            if (totpLength.HasValue &&
                (totpLength.Value < WebPaymentLimits.MinimumLength ||
                 totpLength.Value > WebPaymentLimits.MaximumLength))
            {
                Error = $"'{Where}.totpLength' must be between {WebPaymentLimits.MinimumLength} and {WebPaymentLimits.MaximumLength}.";
                return false;
            }

            Tariff_Id? tariffId = null;

            if (tariffText is not null)
            {

                if (!Tariff_Id.TryParse(tariffText, out var parsed))
                {
                    Error = $"'{Where}.tariffId' must be the id of an OCPI tariff.";
                    return false;
                }

                tariffId = parsed;

            }

            Station = new WebPaymentStation(payId, station, sharedSecret, validityTime, totpLength, tariffId);
            return true;

        }

        #endregion

        #region ToJSON()

        /// <summary>
        /// The station as it is written to the file, its secret with it.
        /// </summary>
        public JObject ToJSON()
        {

            var json = new JObject(
                           new JProperty("payId",         PayId),
                           new JProperty("station",       Station.ToString()),
                           new JProperty("sharedSecret",  SharedSecret)
                       );

            if (ValidityTime.HasValue)  json.Add("validitySeconds",  Math.Round(ValidityTime.Value.TotalSeconds, 3));
            if (TOTPLength.HasValue)    json.Add("totpLength",       TOTPLength.Value);
            if (TariffId.HasValue)      json.Add("tariffId",         TariffId.Value.ToString());

            return json;

        }

        #endregion

        #region (override) ToString()

        /// <summary>
        /// What the log says of it: never its secret.
        /// </summary>
        public override String ToString()
            => $"'{PayId}' for the station '{Station}'";

        #endregion

    }


    /// <summary>
    /// The limits of a station's web payment codes: those of OCPP 2.1's
    /// WebPaymentsCtrlr, which the charging station's own "webPayments"
    /// section is read within.
    /// </summary>
    /// <remarks>
    /// Written out here because that component belongs to the charging
    /// station's side of OCPP 2.1, which a CSMS does not reference. The two
    /// must agree: a code the station may be configured for is one this CSMS
    /// must be able to check.
    /// </remarks>
    public static class WebPaymentLimits
    {

        /// <summary>The shortest a code may be good for.</summary>
        public static readonly TimeSpan  MinimumValidityTime        = TimeSpan.FromSeconds(1);

        /// <summary>How long a code is good for where nobody said.</summary>
        public static readonly TimeSpan  DefaultValidityTime        = TimeSpan.FromSeconds(30);

        /// <summary>The longest a code may be good for.</summary>
        public static readonly TimeSpan  MaximumValidityTime        = TimeSpan.FromHours(1);

        /// <summary>The shortest shared secret.</summary>
        public const           Byte      MinimumSharedSecretLength  = 16;

        /// <summary>The longest shared secret.</summary>
        public const           Byte      MaximumSharedSecretLength  = 255;

        /// <summary>The fewest characters of a code.</summary>
        public const           Byte      MinimumLength              = 6;

        /// <summary>How many characters a code has where nobody said.</summary>
        public const           Byte      DefaultLength              = 12;

        /// <summary>The most characters of a code.</summary>
        public const           Byte      MaximumLength              = 255;

    }

}
