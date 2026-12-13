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

using System.Collections.Concurrent;

using cloud.charging.open.protocols.WWCP.NetworkingNode;

using cloud.charging.open.CSMS.OCPI;
using cloud.charging.open.CSMS.WebPayments;

using V              = cloud.charging.open.protocols.OCPIv2_3_0;
using OCPPv2_1       = cloud.charging.open.protocols.OCPPv2_1;
using OCPPv2_1_CSMS  = cloud.charging.open.protocols.OCPPv2_1.CSMS;
using OCPPResultCode = cloud.charging.open.protocols.OCPP.ResultCode;

#endregion

namespace cloud.charging.open.CSMS
{

    /// <summary>
    /// The price on the display of a station of OCPP 2.1 that sells through the
    /// payment page: its ad hoc tariff of OCPI 2.3.0, given to each EVSE with
    /// SetDefaultTariff (phase 4 of docs/WebPayment-Concept.md in CSMSCLI).
    /// The display and the phone then show the same price.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>When.</b> An EVSE is given its tariff when it first says how it
    /// stands after the station registered - a station says which EVSEs it has
    /// by its StatusNotifications, not by its BootNotification -, and again
    /// whenever its tariff of OCPI is added or changed. A tariff the EVSE was
    /// given since the station registered is not given again.
    /// </para>
    /// <para>
    /// <b>Only OCPP 2.1.</b> OCPP 1.6 has no SetDefaultTariff. A station that
    /// refuses the tariff - or does not answer - sells all the same: the payment
    /// page shows the price, and the refusal is a line in the log.
    /// </para>
    /// </remarks>
    public partial class CSMS
    {

        #region Data

        /// <summary>
        /// The id of the tariff each EVSE was given, or is being given, since
        /// its station last registered.
        /// </summary>
        private readonly ConcurrentDictionary<(String Station, UInt16 EVSE), String>  defaultTariffsGiven  = new ();

        #endregion


        #region (private) BuildDefaultTariffs()

        /// <summary>
        /// Give the EVSEs of the stations of the payment page their tariffs:
        /// after each registration, and with each change of a tariff.
        /// </summary>
        private void BuildDefaultTariffs()
        {

            // A station that registers has forgotten what it was given, or may
            // have: it is given everything again, EVSE by EVSE, as each says
            // how it stands.
            csms01.OCPP.OUT.OnBootNotificationResponseSent += (timestamp, sender, connection, request, response, runtime, sentMessageResult, cancellationToken) => {

                if (response.Status == OCPPv2_1.RegistrationStatus.Accepted)
                {

                    var station = request.NetworkPath.Source.ToString();

                    foreach (var key in defaultTariffsGiven.Keys.Where(key => key.Station == station).ToArray())
                        defaultTariffsGiven.TryRemove(key, out _);

                }

                return Task.CompletedTask;

            };

            if (OCPIVersions.OfType<OCPIv2_3_0>().FirstOrDefault() is OCPIv2_3_0 version)
            {
                version.CommonAPI.OnTariffAdded   += tariff => GiveDefaultTariffsOf(tariff);
                version.CommonAPI.OnTariffChanged += tariff => GiveDefaultTariffsOf(tariff);
            }

        }

        #endregion

        #region (private) GiveDefaultTariffLater(Station, EVSEId)

        /// <summary>
        /// An EVSE said how it stands: it is given its tariff, where it was not
        /// given it since its station registered - not in the handler of the
        /// station's message, which the station waits for.
        /// </summary>
        private void GiveDefaultTariffLater(NetworkingNode_Id  Station,
                                            UInt16             EVSEId)
        {

            if (webPayments.Enabled != true || !IsAWebPaymentStation(Station))
                return;

            _ = Task.Run(() => GiveDefaultTariff(Station, EVSEId));

        }

        #endregion

        #region (private) GiveDefaultTariffsOf(Tariff)

        /// <summary>
        /// A tariff of OCPI was added or changed: every EVSE known to stand at
        /// a station of the payment page is given its tariff again, where it
        /// now has another one - not only the EVSEs of this tariff: an EVSE may
        /// be given another tariff because of it.
        /// </summary>
        private Task GiveDefaultTariffsOf(V.Tariff Tariff)
        {

            if (webPayments.Enabled != true)
                return Task.CompletedTask;

            foreach (var (station, evse) in evseStatuses.Keys.ToArray())
                if (NetworkingNode_Id.TryParse(station, out var stationId) &&
                    IsAWebPaymentStation(stationId))
                {
                    _ = Task.Run(() => GiveDefaultTariff(stationId, evse));
                }

            return Task.CompletedTask;

        }

        #endregion

        #region (private) IsAWebPaymentStation(Station)

        private Boolean IsAWebPaymentStation(NetworkingNode_Id Station)

            => webPayments.StationsOrNone.Any(candidate => candidate.Station == Station);

        #endregion

        #region (private) GiveDefaultTariff(Station, EVSEId)

        /// <summary>
        /// Give an EVSE of a station of OCPP 2.1 its ad hoc tariff, where it was
        /// not given it since its station registered - and whether it took it.
        /// </summary>
        internal async Task<Boolean> GiveDefaultTariff(NetworkingNode_Id  Station,
                                                       UInt16             EVSEId)
        {

            if (SpeaksOCPP16(Station) || !IsConnected(Station.ToString()))
                return false;

            var webPaymentStation = webPayments.StationsOrNone.FirstOrDefault(candidate => candidate.Station == Station);

            if (webPaymentStation is null)
                return false;

            var (_, evse) = WhereItStands(Station, EVSEId);
            var tariff    = AdHocTariffOf(webPaymentStation, evse, TimeProvider.GetUtcNow());

            if (tariff is null)
                return false;

            var key       = (Station.ToString(), EVSEId);
            var tariffId  = DefaultTariff.IdOf(tariff);

            // Given, or being given: once is enough.
            if (defaultTariffsGiven.TryGetValue(key, out var given) && given == tariffId)
                return true;

            defaultTariffsGiven[key] = tariffId;

            try
            {

                var response = await csms01.OCPP.OUT.SetDefaultTariff(
                                         new OCPPv2_1_CSMS.SetDefaultTariffRequest(
                                             SourceRouting.To(Station),
                                             OCPPv2_1.EVSE_Id.Parse(EVSEId),
                                             DefaultTariff.ToOCPP(tariff),
                                             RequestTimeout:  WebPaymentRequestTimeout,
                                             NetworkPath:     FromThisCSMS
                                         )
                                     );

                if (response.Result.ResultCode == OCPPResultCode.OK &&
                    response.Status == OCPPv2_1.TariffSetStatus.Accepted)
                {
                    Log.Info($"The EVSE {EVSEId} of '{Station}' shows the tariff '{tariffId}' of the payment page.", "webpayment", "tariffs", "ocpp");
                    return true;
                }

                // The reason code and the station's own words (AdditionalInfo),
                // as with a tariff refused for a transaction.
                var why = response.Result.ResultCode != OCPPResultCode.OK
                              ? WhyNot(response.Result) + "."
                              : response.Status + WhyRefused(response.StatusInfo);

                Log.Notice($"The EVSE {EVSEId} of '{Station}' did not take the tariff '{tariffId}' of the payment page: {why} " +
                           "The payment page shows the price all the same.",
                           "webpayment", "tariffs", "ocpp");

            }
            catch (Exception e)
            {
                Log.Notice($"The EVSE {EVSEId} of '{Station}' could not be given the tariff '{tariffId}' of the payment page: {e.Message}", "webpayment", "tariffs", "ocpp");
            }

            // Not taken: asked again with the next registration or change -
            // not with every StatusNotification.
            return false;

        }

        #endregion

    }

}
