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

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod.HTTP;

using cloud.charging.open.protocols.WWCP.Node.Configuration;

using POI = cloud.charging.open.protocols.WWCP.POI;

#endregion

namespace cloud.charging.open.CSMS.Configuration
{

    /// <summary>
    /// Paying in steps with GNU Taler on the web payment page (EV Taler,
    /// concepts/EVTaler.md of WWCP_POI): the "evTaler" part of the
    /// "webPayments" section.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>The page asks the backend itself.</b> No offers server stands in
    /// between: the page checks every offer of the backend as an offers server
    /// would - against the station as the roaming network proves it, and the
    /// prices it states - before a phone sees it.
    /// </para>
    /// <para>
    /// <b>What the roaming network says is not configured here.</b> The
    /// merchant, its exchanges, the tariff and the meter's key are read from
    /// the proof of the station, which the trust anchor verifies. The file
    /// names only where that proof is had, whom it is trusted from, and what is
    /// this CSMS's own: the merchant's access token and the key the
    /// settlements are signed with.
    /// </para>
    /// <para>
    /// <b>A secret in the file</b>, as the stations' shared secrets are: the
    /// access token. It is never said in a log and never sent over HTTP.
    /// </para>
    /// </remarks>
    /// <param name="TrustAnchor">The roaming network the EVSEs are proven in, and the keys its proofs are trusted from.</param>
    /// <param name="OperatorId">The charging station operator this CSMS makes EV Taler sessions for.</param>
    /// <param name="MerchantURL">The base URL of the operator's instance of a GNU Taler merchant backend.</param>
    /// <param name="MerchantAccessToken">The access token of that instance, "secret-token:...".</param>
    /// <param name="SettlementKeyFile">The PEM file of the private key settlements are signed with: its public key is one of the operator's in the roaming network. Relative to the configuration file.</param>
    public sealed record EVTalerConfiguration(POI.RoamingNetworkTrustAnchor   TrustAnchor,
                                              POI.ChargingStationOperator_Id  OperatorId,
                                              URL                             MerchantURL,
                                              String                          MerchantAccessToken,
                                              String                          SettlementKeyFile)
    {

        #region (static) TryParse(JSON, Where, out Configuration, out Error)

        /// <summary>
        /// The "evTaler" part, or the one sentence that says what is wrong with
        /// it.
        /// </summary>
        public static Boolean TryParse(JObject                                         JSON,
                                       String                                          Where,
                                       [NotNullWhen(true)]  out EVTalerConfiguration?  Configuration,
                                       [NotNullWhen(false)] out String?                Error)
        {

            Configuration = null;

            if (!ConfigurationReader.TryReadString(JSON, "trustAnchor",          Where, 4096, out var trustAnchorText,  out Error) ||
                !ConfigurationReader.TryReadString(JSON, "operatorId",           Where, 64,   out var operatorIdText,   out Error) ||
                !ConfigurationReader.TryReadString(JSON, "merchantURL",          Where, 512,  out var merchantURLText,  out Error) ||
                !ConfigurationReader.TryReadString(JSON, "merchantAccessToken",  Where, 512,  out var accessToken,      out Error) ||
                !ConfigurationReader.TryReadString(JSON, "settlementKeyFile",    Where, 1024, out var keyFile,          out Error))
            {
                return false;
            }

            if (String.IsNullOrWhiteSpace(trustAnchorText)                                  ||
                !URL.TryParse(trustAnchorText.Trim(), out var trustAnchorURL)               ||
                !POI.RoamingNetworkTrustAnchor.TryParse(trustAnchorURL, out var trustAnchor, out var anchorError))
            {
                Error = $"'{Where}.trustAnchor' must be the trust anchor of the roaming network, its URL with the ids of its identity keys: \"https://hub.example/RNs/rn1?keys=...\".";
                return false;
            }

            if (String.IsNullOrWhiteSpace(operatorIdText) ||
                !POI.ChargingStationOperator_Id.TryParse(operatorIdText.Trim(), out var operatorId))
            {
                Error = $"'{Where}.operatorId' must be the id of the charging station operator, e.g. \"DE*GEF\".";
                return false;
            }

            if (String.IsNullOrWhiteSpace(merchantURLText)                                       ||
                !merchantURLText.Trim().StartsWith("https://", StringComparison.OrdinalIgnoreCase) &&
                !merchantURLText.Trim().StartsWith("http://",  StringComparison.OrdinalIgnoreCase) ||
                !merchantURLText.Trim().EndsWith('/')                                            ||
                !URL.TryParse(merchantURLText.Trim(), out var merchantURL))
            {
                Error = $"'{Where}.merchantURL' must be the base URL of the merchant's instance, ending in a slash: \"https://taler.example/instances/de-gef/\".";
                return false;
            }

            if (String.IsNullOrWhiteSpace(accessToken))
            {
                Error = $"'{Where}.merchantAccessToken' must be the access token of the merchant's instance, \"secret-token:...\".";
                return false;
            }

            if (String.IsNullOrWhiteSpace(keyFile))
            {
                Error = $"'{Where}.settlementKeyFile' must name the PEM file of the private key the settlements are signed with.";
                return false;
            }

            Configuration = new EVTalerConfiguration(trustAnchor,
                                                     operatorId,
                                                     merchantURL,
                                                     accessToken.Trim(),
                                                     keyFile.Trim());
            return true;

        }

        #endregion

        #region ToJSON()

        /// <summary>
        /// The part as it is written to the file - with the access token,
        /// because the file is where it belongs. Nothing in the HTTP API calls
        /// this.
        /// </summary>
        public JObject ToJSON()

            => new (
                   new JProperty("trustAnchor",          TrustAnchor.ToURL()),
                   new JProperty("operatorId",           OperatorId.ToString()),
                   new JProperty("merchantURL",          MerchantURL.ToString()),
                   new JProperty("merchantAccessToken",  MerchantAccessToken),
                   new JProperty("settlementKeyFile",    SettlementKeyFile)
               );

        #endregion

        #region (override) ToString()

        /// <summary>
        /// What the log says of it: never the access token.
        /// </summary>
        public override String ToString()

            => $"EV Taler for '{OperatorId}' in the roaming network '{TrustAnchor.Id}' through {MerchantURL}";

        #endregion

    }

}
