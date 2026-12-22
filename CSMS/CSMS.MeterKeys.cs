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

using cloud.charging.open.CSMS.ChargingTickets;
using cloud.charging.open.CSMS.WebPayments;

using OCPPv1_6       = cloud.charging.open.protocols.OCPPv1_6;
using OCPPv1_6_CS    = cloud.charging.open.protocols.OCPPv1_6.CS;
using OCPPv2_1       = cloud.charging.open.protocols.OCPPv2_1;
using OCPPv2_1_CSMS  = cloud.charging.open.protocols.OCPPv2_1.CSMS;
using OCPPResultCode = cloud.charging.open.protocols.OCPP.ResultCode;

#endregion

namespace cloud.charging.open.CSMS
{

    /// <summary>
    /// The public key of the meter of an EVSE, asked of its station where the
    /// document the meter signed came without it - before the charge is
    /// settled, so that its readings are checked with it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The OCA paper "Signed Meter Values in OCPP" (v1.0, 2025-02-10) lets a
    /// station leave the key out of the signed value -
    /// PublicKeyWithSignedMeterValue Never -, as the CSMS "already knows the
    /// value or requests it": MeterPublicKey&lt;n&gt; of OCPP 1.6, a
    /// configuration key, the connector its EVSE; FiscalMetering's PublicKey
    /// at the EVSE of OCPP 2.1. Both are encoded as the paper's
    /// "oca:base16:asn1:..." in base64.
    /// </para>
    /// <para>
    /// The CSMS asks once the end of the transaction was answered, and settles
    /// the charge after the answer: a reading the meter signed at a change of
    /// the tariff is billed at its price only where its signature was checked,
    /// and without the key it would be billed at the lowest price that held
    /// (see WebPaymentSettlement). It is asked anew each time, not kept: a
    /// meter that was swapped has another key. A station that does not answer
    /// within the timeout of the payment page, or has no key, leaves the
    /// charge settled as before - without it, and said in the log.
    /// </para>
    /// <para>
    /// An end that waits for the key is written down with the charge. A CSMS
    /// started anew while one waited asks again once the station is back,
    /// and settles it then; a station not back within
    /// <see cref="MetersKeyAfterARestart"/> leaves it settled without the
    /// key. A use of a ticket that ended without its record made is taken up
    /// the same way.
    /// </para>
    /// <para>
    /// Never asked where the station's message is handled: the answer comes
    /// over the connection whose message that is.
    /// </para>
    /// </remarks>
    public partial class CSMS
    {

        #region Data

        /// <summary>
        /// The charges paid for whose end waits for the key of the meter: an
        /// end said again meanwhile is not settled twice. Under the lock of the
        /// payment page.
        /// </summary>
        private readonly HashSet<String> endsAwaitingTheKey = [];

        /// <summary>
        /// The uses of tickets whose end waits for the key of the meter, by
        /// their keys: not taken up again by the sweep meanwhile. Under the
        /// lock of the tickets.
        /// </summary>
        private readonly HashSet<String> usesAwaitingTheKey = [];

        /// <summary>
        /// Ends that waited for the key when this CSMS stopped, whose stations
        /// are not back yet, and when a sweep first found them.
        /// </summary>
        private readonly ConcurrentDictionary<String, DateTimeOffset> keylessEndsFound = new();

        /// <summary>
        /// How long a CSMS started anew waits for the station of an end that
        /// waited for the key of its meter to come back, before it settles it
        /// without the key.
        /// </summary>
        public static readonly TimeSpan MetersKeyAfterARestart = TimeSpan.FromMinutes(5);

        #endregion


        #region (private) AskAgainNow(Id, Station, Now)

        /// <summary>
        /// Whether an end that waited for the key when this CSMS stopped is to
        /// be taken up now: once its station is back, to ask again - or, where
        /// it was not back within <see cref="MetersKeyAfterARestart"/>, to be
        /// settled without the key.
        /// </summary>
        /// <param name="Id">The session, or the key of the use of a ticket.</param>
        /// <param name="Station">Its station.</param>
        /// <param name="Now">The time of the sweep.</param>
        private Boolean AskAgainNow(String          Id,
                                    String          Station,
                                    DateTimeOffset  Now)
        {

            var found = keylessEndsFound.GetOrAdd(Id, Now);

            if (!IsConnected(Station) && found + MetersKeyAfterARestart > Now)
                return false;

            keylessEndsFound.TryRemove(Id, out _);
            return true;

        }

        #endregion


        #region (private) AskForTheMetersKey(Station, EVSEId, OCPP16)

        /// <summary>
        /// The public key of the meter of an EVSE, as hex, as its station says
        /// it - null where it has none, does not say, or could not be asked.
        /// </summary>
        /// <param name="Station">The station.</param>
        /// <param name="EVSEId">The EVSE; over OCPP 1.6 its connector.</param>
        /// <param name="OCPP16">Whether the station speaks OCPP 1.6.</param>
        private async Task<String?> AskForTheMetersKey(String   Station,
                                                       UInt16   EVSEId,
                                                       Boolean  OCPP16)
        {

            var name = OCPP16
                           ? OCPPv1_6.ConfigurationKey.Keys.MeterPublicKeyPrefix + EVSEId
                           : $"FiscalMetering[EVSE {EVSEId}].PublicKey";

            try
            {

                String? value;

                if (OCPP16)
                {

                    var response = await csms16.OCPP.OUT.GetConfiguration(
                                             new OCPPv1_6_CS.GetConfigurationRequest(
                                                 SourceRouting.To(NetworkingNode_Id.Parse(Station)),
                                                 [ name ],
                                                 RequestTimeout:  WebPaymentRequestTimeout,
                                                 NetworkPath:     FromThisCSMS
                                             )
                                         );

                    if (response.Result.ResultCode != OCPPResultCode.OK)
                    {
                        Log.Warning($"The key of the meter of the EVSE {EVSEId} of '{Station}' could not be asked for as {name}: {WhyNot(response.Result)}. Its signed readings are checked without it.", "transparency", "ocpp");
                        return null;
                    }

                    value = response.ConfigurationKeys.
                                Where (key => String.Equals(key.Key, name, StringComparison.OrdinalIgnoreCase)).
                                Select(key => key.Value).
                                FirstOrDefault();

                }
                else
                {

                    var response = await csms01.OCPP.OUT.GetVariables(
                                             new OCPPv2_1_CSMS.GetVariablesRequest(
                                                 SourceRouting.To(NetworkingNode_Id.Parse(Station)),
                                                 [ new OCPPv2_1.GetVariableData(new OCPPv2_1.Component("FiscalMetering", EVSE: new OCPPv2_1.EVSE(OCPPv2_1.EVSE_Id.Parse(EVSEId))),
                                                                                new OCPPv2_1.Variable("PublicKey")) ],
                                                 RequestTimeout:  WebPaymentRequestTimeout,
                                                 NetworkPath:     FromThisCSMS
                                             )
                                         );

                    if (response.Result.ResultCode != OCPPResultCode.OK)
                    {
                        Log.Warning($"The key of the meter of the EVSE {EVSEId} of '{Station}' could not be asked for as {name}: {WhyNot(response.Result)}. Its signed readings are checked without it.", "transparency", "ocpp");
                        return null;
                    }

                    value = response.Results.
                                Where (result => result.AttributeStatus == OCPPv2_1.GetVariableStatus.Accepted &&
                                                 String.Equals(result.Component.Name, "FiscalMetering", StringComparison.OrdinalIgnoreCase)).
                                Select(result => result.AttributeValue).
                                FirstOrDefault();

                }

                if (MeterKeyOf(value) is String key)
                {
                    Log.Info($"The key of the meter of the EVSE {EVSEId} of '{Station}' was asked for as {name}: its signed readings are checked with it.", "transparency", "ocpp");
                    return key;
                }

                Log.Warning($"'{Station}' has no key of the meter of the EVSE {EVSEId} as {name}. Its signed readings are checked without it.", "transparency", "ocpp");
                return null;

            }
            catch (Exception e)
            {
                Log.Warning($"The key of the meter of the EVSE {EVSEId} of '{Station}' could not be asked for as {name}: {e.Message} Its signed readings are checked without it.", "transparency", "ocpp");
                return null;
            }

        }

        #endregion

        #region (private static) NeedsTheMetersKey(Session) / NeedsTheMetersKey(Use)

        /// <summary>
        /// Whether the meter signed what a charge took, and its key did not
        /// come with it.
        /// </summary>
        private static Boolean NeedsTheMetersKey(WebPaymentSession Session)
            => Session.SignedMeterData is not null && Session.MeterPublicKey is null;

        /// <summary>
        /// Whether the meter signed what a use of a ticket took, and its key
        /// did not come with it.
        /// </summary>
        private static Boolean NeedsTheMetersKey(TicketUse Use)
            => Use.SignedMeterData is not null && Use.MeterPublicKey is null && Use.EVSEId is > 0;

        #endregion

        #region (private) EndWithTheMetersKey(Session, At, StoppedReason, OCPP16)

        /// <summary>
        /// A charge paid for that ended with a document the meter signed and no
        /// key: settled and paid once the key was asked for. Not awaited where
        /// the end is handled.
        /// </summary>
        private async Task EndWithTheMetersKey(WebPaymentSession  Session,
                                               DateTimeOffset     At,
                                               String?            StoppedReason,
                                               Boolean            OCPP16)
        {

            var key = await AskForTheMetersKey(Session.Station, Session.EVSEId, OCPP16);

            lock (payLock)
            {

                endsAwaitingTheKey.Remove(Session.Id);

                Session.KeylessEndAt      = null;
                Session.KeylessEndReason  = null;
                Session.KeylessEndOCPP16  = false;

                if (key is not null)
                    Session.MeterPublicKey = key;

                EndedAt(Session, At, StoppedReason);

                SaveWebPayments();

            }

            await AfterwardsOf(null, Session);

        }

        #endregion

        #region (private) EndWithTheMetersKey(Use, IsATicket, OCPP16)

        /// <summary>
        /// A use of a ticket that ended with a document the meter signed and no
        /// key: its record made once the key was asked for, where it is a
        /// ticket's. Not awaited where the end is handled.
        /// </summary>
        private async Task EndWithTheMetersKey(TicketUse  Use,
                                               Boolean    IsATicket,
                                               Boolean    OCPP16)
        {

            try
            {

                var key = await AskForTheMetersKey(Use.Station, Use.EVSEId!.Value, OCPP16);

                if (key is not null)
                {
                    lock (ticketLock)
                    {
                        Use.MeterPublicKey ??= key;
                        SaveTicketUses();
                    }
                }

                if (IsATicket)
                    await EndOfATicketUse(Use);

            }
            finally
            {
                // Only once its record was made: the sweep takes up an end
                // without one.
                lock (ticketLock)
                    usesAwaitingTheKey.Remove(Use.Key);
            }

        }

        #endregion

    }

}
