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

using System.Globalization;

using Newtonsoft.Json.Linq;

using V = cloud.charging.open.protocols.OCPIv2_3_0;

#endregion

namespace cloud.charging.open.CSMS.WebPayments
{

    /// <summary>
    /// Another tariff the CSMS gave a charge paid for on the page while it ran
    /// (ChangeTransactionTariff of OCPP 2.1).
    /// </summary>
    /// <remarks>
    /// It holds from when the station's meter read at it - the moment the
    /// station said in its TransactionEvent of the change -, or, until the
    /// station says so, from when the station took it. Asked but not taken,
    /// it holds not at all; refused, it is let go of.
    /// </remarks>
    public sealed class WebPaymentTariffChange
    {

        #region Properties

        /// <summary>When the CSMS asked the station.</summary>
        public DateTimeOffset   Asked       { get; }

        /// <summary>Why: "operator" where somebody changed it by hand, "cheaper" where the tariff of the EVSE became cheaper.</summary>
        public String           Why         { get; }

        /// <summary>The tariff of OCPI.</summary>
        public JObject          TariffOCPI  { get; }

        /// <summary>The tariff as the page shows it.</summary>
        public JObject?         Tariff      { get; }

        /// <summary>The id of the tariff as the station was given it.</summary>
        public String           TariffId    { get; }

        /// <summary>When the station took it; null while it was not.</summary>
        public DateTimeOffset?  Accepted    { get; set; }

        /// <summary>When the station said its meter read at it.</summary>
        public DateTimeOffset?  ReadAt      { get; set; }

        /// <summary>
        /// From when it holds: when the meter read at it, or when the station
        /// took it; null while it was not taken.
        /// </summary>
        public DateTimeOffset?  From
            => Accepted.HasValue ? ReadAt ?? Accepted : null;

        /// <summary>The tariff of OCPI, read once; null where it cannot be.</summary>
        public V.Tariff?        Parsed
        {
            get
            {

                if (parsed is null && V.Tariff.TryParse(TariffOCPI, out var tariff, out _))
                    parsed = tariff;

                return parsed;

            }
        }

        private V.Tariff? parsed;

        #endregion

        #region Constructor(s)

        public WebPaymentTariffChange(DateTimeOffset  Asked,
                                      String          Why,
                                      JObject         TariffOCPI,
                                      JObject?        Tariff,
                                      String          TariffId)
        {

            this.Asked       = Asked;
            this.Why         = Why;
            this.TariffOCPI  = TariffOCPI;
            this.Tariff      = Tariff;
            this.TariffId    = TariffId;

        }

        #endregion


        #region ToJSON() / TryParse(JSON, out Change)

        public JObject ToJSON()
        {

            var json = new JObject(
                           new JProperty("asked",       Asked.ToString("o")),
                           new JProperty("why",         Why),
                           new JProperty("tariffId",    TariffId),
                           new JProperty("tariffOCPI",  TariffOCPI.DeepClone())
                       );

            if (Tariff   is not null) json.Add("tariff",    Tariff.DeepClone());
            if (Accepted is not null) json.Add("accepted",  Accepted.Value.ToString("o"));
            if (ReadAt   is not null) json.Add("readAt",    ReadAt.  Value.ToString("o"));

            return json;

        }

        public static Boolean TryParse(JObject JSON, out WebPaymentTariffChange? Change)
        {

            Change = null;

            if (Timestamp(JSON, "asked") is not DateTimeOffset asked ||
                JSON.Value<String>("why")       is not String why    ||
                JSON.Value<String>("tariffId")  is not String id     ||
                JSON["tariffOCPI"]              is not JObject ocpi)
            {
                return false;
            }

            Change = new WebPaymentTariffChange(asked, why, ocpi, JSON["tariff"] as JObject, id) {
                         Accepted  = Timestamp(JSON, "accepted"),
                         ReadAt    = Timestamp(JSON, "readAt")
                     };

            return true;

        }

        private static DateTimeOffset? Timestamp(JObject JSON, String Name)

            => JSON.Value<String>(Name) is String text &&
               DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var timestamp)
                   ? timestamp
                   : null;

        #endregion

    }

}
