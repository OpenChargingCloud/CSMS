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

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;

using cloud.charging.open.protocols.OCPI;
using cloud.charging.open.protocols.WWCP.NetworkingNode;

using V = cloud.charging.open.protocols.OCPIv2_3_0;

#endregion

namespace cloud.charging.open.CSMS.Tests
{

    /// <summary>
    /// Paying on the page for a charge at a station of OCPP 1.6: told of with
    /// the vendor DataTransfers, started with RemoteStartTransaction and the
    /// session's token, followed by StartTransaction, MeterValues,
    /// StatusNotification and StopTransaction, stopped with
    /// RemoteStopTransaction.
    /// </summary>
    [TestFixture]
    public class WebPayment16Tests : AWebPaymentChargingTests
    {

        #region Data

        private const String Vendor = "cloud.charging.open";

        #endregion

        #region (override) Subprotocol / StatusNotification

        protected override String Subprotocol
            => "ocpp1.6";

        /// <summary>
        /// A StatusNotification of OCPP 1.6 for the connector: "Occupied", as
        /// OCPP 2.1 says it, is "Charging" here.
        /// </summary>
        protected override Task StatusNotification(Int32 EVSEId, String Status)

            => SendToTheCSMS(new JArray(2, Guid.NewGuid().ToString(), "StatusNotification", new JObject(
                                 new JProperty("connectorId",  EVSEId),
                                 new JProperty("errorCode",    "NoError"),
                                 new JProperty("status",       Status == "Occupied" ? "Charging" : Status),
                                 new JProperty("timestamp",    Timestamp())
                             )));

        #endregion


        #region (private) The station of OCPP 1.6

        private static String Timestamp()
            => DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ");

        /// <summary>
        /// The station takes every DataTransfer, every start and every stop on
        /// - and knows no configuration key it is asked for.
        /// </summary>
        private void TheStationGoesAlong16(String Start = "Accepted")
        {

            OnCall = (action, payload, n) => action switch {
                         "DataTransfer"            => [ new JArray(3, "{id}", new JObject(new JProperty("status", "Accepted"))) ],
                         "RemoteStartTransaction"  => [ new JArray(3, "{id}", new JObject(new JProperty("status", Start))) ],
                         "RemoteStopTransaction"   => [ new JArray(3, "{id}", new JObject(new JProperty("status", "Accepted"))) ],
                         "SetDefaultTariff"        => [ new JArray(3, "{id}", new JObject(new JProperty("status", "Accepted"))) ],
                         "GetConfiguration"        => [ new JArray(3, "{id}", new JObject(new JProperty("configurationKey", new JArray()),
                                                                                         new JProperty("unknownKey",       payload["key"] ?? new JArray()))) ],
                         _                         => []
                     };

        }

        /// <summary>
        /// The DataTransfers of the CSMS's vendor the station got, by message.
        /// </summary>
        private JObject[] DataTransfersOf(String MessageId)

            => CallsOf("DataTransfer").
                   Where (call => call.Value<String>("vendorId") == Vendor && call.Value<String>("messageId") == MessageId).
                   Select(call => call["data"] is JObject data ? data : JObject.Parse(call.Value<String>("data")!)).
                   ToArray();

        /// <summary>
        /// The station sends a CALL of OCPP 1.6, and gets the CSMS's answer.
        /// </summary>
        private async Task<JObject> Ask(String Action, JObject Payload)
        {

            var answer = await AskTheCSMS(new JArray(2, Guid.NewGuid().ToString(), Action, Payload));

            Assert.That(answer[0]!.Value<Int32>(), Is.EqualTo(3), answer.ToString());

            return (JObject) answer[2]!;

        }

        private Task<JObject> StartTransaction(String IdTag, Int64 MeterStartWh)

            => Ask("StartTransaction", new JObject(
                       new JProperty("connectorId",  1),
                       new JProperty("idTag",        IdTag),
                       new JProperty("meterStart",   MeterStartWh),
                       new JProperty("timestamp",    Timestamp())
                   ));

        private Task<JObject> MeterValues(Int64 TransactionId, Int64 MeterWh, String Unit = "Wh")

            => Ask("MeterValues", new JObject(
                       new JProperty("connectorId",    1),
                       new JProperty("transactionId",  TransactionId),
                       new JProperty("meterValue",     new JArray(new JObject(
                           new JProperty("timestamp",     Timestamp()),
                           new JProperty("sampledValue",  new JArray(new JObject(
                               new JProperty("value",      Unit == "kWh" ? (MeterWh / 1000m).ToString(System.Globalization.CultureInfo.InvariantCulture) : MeterWh.ToString()),
                               new JProperty("measurand",  "Energy.Active.Import.Register"),
                               new JProperty("unit",       Unit)
                           )))
                       )))
                   ));

        /// <summary>
        /// The station says the transaction ended - with, where given, the
        /// document its meter signed, as a sampled value of the format
        /// SignedData in the transaction data.
        /// </summary>
        private Task<JObject> StopTransaction(Int64    TransactionId,
                                              Int64    MeterStopWh,
                                              String   Reason       = "Remote",
                                              String?  SignedData   = null)
        {

            var request = new JObject(
                              new JProperty("transactionId",  TransactionId),
                              new JProperty("meterStop",      MeterStopWh),
                              new JProperty("timestamp",      Timestamp()),
                              new JProperty("reason",         Reason)
                          );

            if (SignedData is not null)
                request.Add("transactionData", new JArray(new JObject(
                                new JProperty("timestamp",     Timestamp()),
                                new JProperty("sampledValue",  new JArray(new JObject(
                                    new JProperty("value",      SignedData),
                                    new JProperty("context",    "Transaction.End"),
                                    new JProperty("format",     "SignedData"),
                                    new JProperty("measurand",  "Energy.Active.Import.Register"),
                                    new JProperty("unit",       "Wh")
                                )))
                            )));

            return Ask("StopTransaction", request);

        }

        /// <summary>
        /// A charge paid for, started at the station with the meter as said:
        /// its session, the key, the payment, the token and the transaction.
        /// </summary>
        private async Task<(String Session, String Key, String Payment, String IdTag, Int64 TransactionId)> Charging16(HttpClient  Phone,
                                                                                                                     Int64       MeterStartWh = 1_000)
        {

            await AtTheLocation();
            await WithAPrice();
            TheStationGoesAlong16();

            var session   = await Opened(Phone);
            var paid      = await Post(Phone, $"api/sessions/{session}/pay");

            Assert.That(paid.Value<Boolean>("ok"), Is.True, paid.ToString());

            var key       = paid.Value<String>("key")!;
            var payment   = paid.Value<String>("redirect")!["/fakepsp/".Length..];

            var accepted  = await Post(Phone, $"api/psp/fake/{payment}", new JObject(new JProperty("decision", "accept")));
            Assert.That(accepted.Value<Boolean>("ok"), Is.True, accepted.ToString());

            var idTag     = CallsOf("RemoteStartTransaction").Single().Value<String>("idTag")!;
            var started   = await StartTransaction(idTag, MeterStartWh);

            Assert.That(started["idTagInfo"]?.Value<String>("status"), Is.EqualTo("Accepted"), started.ToString());

            await Until(Phone, session, "charging");

            return (session, key, payment, idTag, started.Value<Int64>("transactionId"));

        }

        #endregion


        #region PaidStartedChargedStoppedAndSettled()

        [Test]
        public async Task PaidStartedChargedStoppedAndSettled()
        {

            await AtTheLocation();
            await WithAPrice();
            TheStationGoesAlong16();

            using var phone   = Phone();
            var session       = await Opened(phone);

            // Pay: the station is told to keep its connector, in the vendor
            // DataTransfer of the CSMS.
            var paid          = await Post(phone, $"api/sessions/{session}/pay");

            Assert.That(paid.Value<Boolean>("ok"),     Is.True, paid.ToString());
            Assert.That(paid.Value<String>("state"),   Is.EqualTo("paying"));

            var key           = paid.Value<String>("key")!;
            var payment       = paid.Value<String>("redirect")!["/fakepsp/".Length..];

            var notified      = DataTransfersOf("NotifyWebPaymentStarted");
            Assert.That(notified,                                  Has.Length.EqualTo(1));
            Assert.That(notified[0].Value<Int32>("connectorId"),   Is.EqualTo(1));
            Assert.That(notified[0].Value<Int32>("timeout"),       Is.GreaterThan(0));

            // The provider says yes: a RemoteStartTransaction at the connector,
            // with a token of this session that fits an idTag of OCPP 1.6.
            var accepted = await Post(phone, $"api/psp/fake/{payment}", new JObject(new JProperty("decision", "accept")));
            Assert.That(accepted.Value<Boolean>("ok"), Is.True, accepted.ToString());

            var start = CallsOf("RemoteStartTransaction").Single();
            var idTag = start.Value<String>("idTag")!;

            Assert.That(start.Value<Int32>("connectorId"),  Is.EqualTo(1));
            Assert.That(idTag,                              Has.Length.LessThanOrEqualTo(20));
            Assert.That(idTag,                              Does.StartWith("WP"));

            // An Authorize of the token is answered yes - at this station.
            var authorized = await Ask("Authorize", new JObject(new JProperty("idTag", idTag)));
            Assert.That(authorized["idTagInfo"]?.Value<String>("status"), Is.EqualTo("Accepted"), authorized.ToString());

            Assert.That(CSMS.IsWebPaymentToken("cs001", idTag), Is.True);
            Assert.That(CSMS.IsWebPaymentToken("cs002", idTag), Is.False);

            // The station starts: the CSMS names the transaction.
            var started = await StartTransaction(idTag, 1_000);
            Assert.That(started["idTagInfo"]?.Value<String>("status"), Is.EqualTo("Accepted"), started.ToString());

            var transactionId = started.Value<Int64>("transactionId");

            await Until(phone, session, "charging");

            // 10 kWh, said in kWh.
            await MeterValues(transactionId, 11_000, "kWh");
            await StationsAtLocations.Until(() => Get(phone, $"api/sessions/{session}").GetAwaiter().GetResult()["charging"]?.Value<Decimal>("energyKWh") == 10m,
                                            "the energy never got to 10 kWh");

            var charging = await Get(phone, $"api/sessions/{session}");
            Assert.That(charging["charging"]?.Value<Boolean>("canStop"),    Is.True);
            Assert.That(charging["charging"]?.Value<Decimal>("costSoFar"),  Is.EqualTo(4.9m));

            // Stopped on the phone: a RemoteStopTransaction of that transaction.
            var stopping = await Post(phone, $"api/sessions/{session}/stop", new JObject(new JProperty("key", key)));
            Assert.That(stopping.Value<String>("state"), Is.EqualTo("stopping"), stopping.ToString());
            Assert.That(CallsOf("RemoteStopTransaction").Single().Value<Int64>("transactionId"), Is.EqualTo(transactionId));

            // The station says it ended: what it cost is taken.
            await StopTransaction(transactionId, 21_000);
            var ended = await Until(phone, session, "ended");

            Assert.That(ended["receipt"]?.Value<Decimal>("energyKWh"),  Is.EqualTo(20m));
            Assert.That(ended["receipt"]?.Value<Decimal>("cost"),       Is.EqualTo(9.8m));
            Assert.That(ended["receipt"]?.Value<Decimal>("captured"),   Is.EqualTo(9.8m));

            await StationsAtLocations.Until(() => Provider.Get(payment)?.State == "captured", "the money was never taken");
            Assert.That(Provider.Get(payment)?.Captured, Is.EqualTo(9.8m));

            Assert.That(CSMS.IsWebPaymentToken("cs001", idTag), Is.False);

        }

        #endregion

        #region ASignedChargeAfterTheOCAPaper_IsCheckedWithItsKey()

        /// <summary>
        /// OCPP 1.6 after the OCA paper "Signed Meter Values in OCPP" (v1.0,
        /// 2025-02-10): the value of the format SignedData is the
        /// SignedMeterValueType of OCPP 2.x as JSON - the document in base64,
        /// the meter's public key as "oca:base16:asn1:..." in base64. The
        /// receipt checks the document with that key.
        /// </summary>
        [Test]
        public async Task ASignedChargeAfterTheOCAPaper_IsCheckedWithItsKey()
        {

            using var phone = Phone();

            var (session, key, _, _, transactionId) = await Charging16(phone);

            await Post(phone, $"api/sessions/{session}/stop", new JObject(new JProperty("key", key)));

            // Signed as a meter of today signs it, its key the
            // SubjectPublicKeyInfo printed on it.
            var (document, spki) = SignedOCMF.OfECDSA(1, 21);

            var value  = new JObject(
                             new JProperty("signedMeterData",  Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(document))),
                             new JProperty("signingMethod",    ""),
                             new JProperty("encodingMethod",   "OCMF"),
                             new JProperty("publicKey",        Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("oca:base16:asn1:" + spki.ToLowerInvariant())))
                         ).ToString(Newtonsoft.Json.Formatting.None);

            await StopTransaction(transactionId, 21_000, SignedData: value);
            await Until(phone, session, "ended");

            var transparency = (await Receipt(phone, session))["transparency"] as JObject;

            Assert.That(transparency,                                       Is.Not.Null);
            Assert.That(transparency!.Value<String>("verification"),        Is.EqualTo("ValidSignature"));
            Assert.That(transparency.Value<String>("publicKey"),            Is.EqualTo(spki));

            // The document as the meter signed it, not its base64.
            using var ocmf = await phone.GetAsync($"api/sessions/{session}/receipt/ocmf");

            Assert.That(await ocmf.Content.ReadAsStringAsync(),  Is.EqualTo(document));

        }

        #endregion

        #region ASignedChargeWithoutItsKey_IsCheckedWithTheKeyAskedFor()

        /// <summary>
        /// The OCA paper's value without its key - PublicKeyWithSignedMeterValue
        /// Never: the CSMS asks the station for MeterPublicKey1, the connector
        /// the EVSE, before it settles the charge, and checks the document
        /// with the key it is told.
        /// </summary>
        [Test]
        public async Task ASignedChargeWithoutItsKey_IsCheckedWithTheKeyAskedFor()
        {

            using var phone = Phone();

            var (session, key, _, _, transactionId) = await Charging16(phone);

            var (document, spki) = SignedOCMF.OfECDSA(1, 21);

            var goesAlong = OnCall;

            OnCall = (action, payload, n) => action == "GetConfiguration"
                                                 ? [ new JArray(3, "{id}", new JObject(
                                                         new JProperty("configurationKey", new JArray(new JObject(
                                                             new JProperty("key",       "MeterPublicKey1"),
                                                             new JProperty("readonly",  true),
                                                             new JProperty("value",     Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("oca:base16:asn1:" + spki.ToLowerInvariant())))
                                                         )))
                                                     )) ]
                                                 : goesAlong(action, payload, n);

            await Post(phone, $"api/sessions/{session}/stop", new JObject(new JProperty("key", key)));

            var value  = new JObject(
                             new JProperty("signedMeterData",  Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(document))),
                             new JProperty("signingMethod",    ""),
                             new JProperty("encodingMethod",   "OCMF"),
                             new JProperty("publicKey",        "")
                         ).ToString(Newtonsoft.Json.Formatting.None);

            await StopTransaction(transactionId, 21_000, SignedData: value);
            await Until(phone, session, "ended");

            var transparency = (await Receipt(phone, session))["transparency"] as JObject;

            Assert.That(transparency,                                       Is.Not.Null);
            Assert.That(transparency!.Value<String>("verification"),        Is.EqualTo("ValidSignature"));
            Assert.That(transparency.Value<String>("publicKey"),            Is.EqualTo(spki));
            Assert.That(CallsOf("GetConfiguration").Single()["key"]!.Values<String>().ToArray(), Is.EqualTo(new[] { "MeterPublicKey1" }));

        }

        #endregion

        #region AnEVSEOfOCPP16_IsGivenItsTariff_ByItsConnector()

        /// <summary>
        /// A station of OCPP 1.6 is given the ad hoc tariff of each EVSE as the
        /// SetDefaultTariff of OCPP 2.1, a message of its own: the EVSE by its
        /// connector id, the tariff as in OCPP 2.1 - and once.
        /// </summary>
        [Test]
        public async Task AnEVSEOfOCPP16_IsGivenItsTariff_ByItsConnector()
        {

            TheStationGoesAlong16();
            await AtTheLocation();
            await WithAPrice();

            await StationsAtLocations.Until(() => CallsOf("SetDefaultTariff").Length >= 1,
                                            $"the station was never given its tariff: {String.Join(", ", Calls.Select(call => call[2]))}");

            var given = CallsOf("SetDefaultTariff").Single();

            Assert.That(given.Value<Int32>("connectorId"),                                Is.EqualTo(1));
            Assert.That(given["evseId"],                                                  Is.Null);
            Assert.That(given["tariff"]?.Value<String>("tariffId"),                       Does.StartWith(TariffId + "@"));
            Assert.That(given["tariff"]?["energy"]?["prices"]?[0]?.Value<Decimal>("priceKwh"), Is.GreaterThan(0m));

            Assert.That(await CSMS.GiveDefaultTariff(NetworkingNode_Id.Parse("cs001"), 1), Is.True);
            Assert.That(CallsOf("SetDefaultTariff"), Has.Length.EqualTo(1));

        }

        #endregion

        #region ASignedChargeIsCheckedWithoutAKey()

        /// <summary>
        /// A station of OCPP 1.6 that sends the document the meter signed with
        /// StopTransaction as it stands, without its public key, and knows no
        /// MeterPublicKey1 when it is asked for it: the receipt says it is
        /// signed, to be checked with the key on the meter, and offers both
        /// files.
        /// </summary>
        [Test]
        public async Task ASignedChargeIsCheckedWithoutAKey()
        {

            using var phone = Phone();

            var (session, key, _, _, transactionId) = await Charging16(phone);

            await Post(phone, $"api/sessions/{session}/stop", new JObject(new JProperty("key", key)));

            var (document, _) = SignedOCMF.Of(1, 21);

            await StopTransaction(transactionId, 21_000, SignedData: document);
            await Until(phone, session, "ended");

            var transparency = (await Receipt(phone, session))["transparency"] as JObject;

            Assert.That(transparency,                                       Is.Not.Null);
            Assert.That(transparency!.Value<String>("verification"),        Is.EqualTo("PublicKeyNotFound"));
            Assert.That(transparency["publicKey"]?.Type,                    Is.EqualTo(JTokenType.Null));
            Assert.That(transparency["files"]!.Values<String>().ToArray(),  Does.Contain("ocmf"));
            Assert.That(CallsOf("GetConfiguration").Single()["key"]!.Values<String>().ToArray(), Is.EqualTo(new[] { "MeterPublicKey1" }), "the key was not asked for");

            using var ocmf = await phone.GetAsync($"api/sessions/{session}/receipt/ocmf");

            Assert.That(ocmf.StatusCode,                         Is.EqualTo(System.Net.HttpStatusCode.OK));
            Assert.That(await ocmf.Content.ReadAsStringAsync(),  Is.EqualTo(document));

        }

        #endregion

        #region WhatWasHeldStopsTheCharge()

        /// <summary>
        /// OCPP 1.6 has no limit of cost: the CSMS stops the charge once it
        /// cost what was held, and takes no more than that.
        /// </summary>
        [Test]
        public async Task WhatWasHeldStopsTheCharge()
        {

            using var phone = Phone();

            var (session, _, payment, _, transactionId) = await Charging16(phone);

            // 99 kWh: 48.51 EUR.
            await MeterValues(transactionId, 100_000);
            await StationsAtLocations.Until(() => Get(phone, $"api/sessions/{session}").GetAwaiter().GetResult()["charging"]?.Value<Decimal>("energyKWh") == 99m,
                                            "the energy never got to 99 kWh");

            Assert.That(CallsOf("RemoteStopTransaction"), Is.Empty);

            // 103 kWh: 50.47 EUR.
            await MeterValues(transactionId, 104_000);

            var stopping = await Until(phone, session, "stopping");

            Assert.That(stopping["charging"]?.Value<Boolean>("limitReached"),                        Is.True);
            Assert.That(CallsOf("RemoteStopTransaction").Single().Value<Int64>("transactionId"),    Is.EqualTo(transactionId));

            await MeterValues    (transactionId, 105_000);
            await StopTransaction(transactionId, 105_000);

            var ended = await Until(phone, session, "ended");

            Assert.That(CallsOf("RemoteStopTransaction"),                   Has.Length.EqualTo(1));
            Assert.That(ended["receipt"]?.Value<Decimal>("cost"),           Is.EqualTo(50.96m));
            Assert.That(ended["receipt"]?.Value<Decimal>("captured"),       Is.EqualTo(50m));

            await StationsAtLocations.Until(() => Provider.Get(payment)?.State == "captured", "the money was never taken");
            Assert.That(Provider.Get(payment)?.Captured, Is.EqualTo(50m));

        }

        #endregion

        #region AStatusNotificationSaysWhetherTheCarCharges()

        /// <summary>
        /// Whether the car takes energy, OCPP 1.6 says in StatusNotifications
        /// alone: SuspendedEV is not charging, Charging is.
        /// </summary>
        [Test]
        public async Task AStatusNotificationSaysWhetherTheCarCharges()
        {

            using var phone = Phone();

            var (session, _, _, _, _) = await Charging16(phone);

            await StatusNotification(1, "SuspendedEV");
            await StationsAtLocations.Until(() => CSMS.WebPaymentSessionById(session)?.Samples.LastOrDefault()?.Charging == false,
                                            "the session never heard the car stopped taking energy");

            await StatusNotification(1, "Charging");
            await StationsAtLocations.Until(() => CSMS.WebPaymentSessionById(session)?.Samples.LastOrDefault()?.Charging == true,
                                            "the session never heard the car took energy again");

        }

        #endregion

        #region ADeclinedPaymentTellsTheStation()

        [Test]
        public async Task ADeclinedPaymentTellsTheStation()
        {

            await AtTheLocation();
            await WithAPrice();
            TheStationGoesAlong16();

            using var phone   = Phone();
            var session       = await Opened(phone);
            var paid          = await Post(phone, $"api/sessions/{session}/pay");
            var payment       = paid.Value<String>("redirect")!["/fakepsp/".Length..];

            await Post(phone, $"api/psp/fake/{payment}", new JObject(new JProperty("decision", "decline")));

            var failed = await Until(phone, session, "failed");

            Assert.That(failed.Value<String>("failure"),        Is.EqualTo("declined"));
            Assert.That(CallsOf("RemoteStartTransaction"),      Is.Empty);

            await StationsAtLocations.Until(() => DataTransfersOf("NotifyWebPaymentFailed").Any(data => data.Value<Int32>("connectorId") == 1),
                                            "the station was never told the payment failed");

        }

        #endregion

        #region AStationThatWillNotStartCostsNothing()

        [Test]
        public async Task AStationThatWillNotStartCostsNothing()
        {

            await AtTheLocation();
            await WithAPrice();
            TheStationGoesAlong16(Start: "Rejected");

            using var phone   = Phone();
            var session       = await Opened(phone);
            var paid          = await Post(phone, $"api/sessions/{session}/pay");
            var payment       = paid.Value<String>("redirect")!["/fakepsp/".Length..];

            await Post(phone, $"api/psp/fake/{payment}", new JObject(new JProperty("decision", "accept")));

            var failed = await Until(phone, session, "failed");

            Assert.That(failed.Value<String>("failure"),  Is.EqualTo("refused"));

            await StationsAtLocations.Until(() => Provider.Get(payment)?.State == "cancelled", "the money held was never let go of");
            await StationsAtLocations.Until(() => DataTransfersOf("NotifyWebPaymentFailed").Length == 1,
                                            "the station was never told the payment failed");

        }

        #endregion

        #region ATariffByHand_IsTheMessageOfItsOwnOfOCPP16()

        /// <summary>
        /// OCPP 1.6 has a ChangeTransactionTariff of its own here: the same
        /// tariff as in OCPP 2.1, of its transaction of OCPP 1.6. A refusal is
        /// said in the station's own words, its status info as OCPP 1.6 has
        /// it; a yes holds from when it was said - the station of OCPP 1.6
        /// sends no TransactionEvent to say when its meter read.
        /// </summary>
        [Test]
        public async Task ATariffByHand_IsTheMessageOfItsOwnOfOCPP16()
        {

            using var phone = Phone();

            var (session, _, _, _, transactionId) = await Charging16(phone);

            var added = await StationsAtLocations.Of(CSMS).CommonAPI.AddTariff(
                                  new V.Tariff(
                                      CSMS.PartyId.CountryCode,
                                      CSMS.PartyId.PartyId,
                                      Tariff_Id.Parse("KULANZ"),
                                      Currency.EUR,
                                      [ new V.TariffElement(new V.PriceComponent(TariffDimension.ENERGY, 0.29m, 19m)) ],
                                      V.TaxIncluded.Yes,
                                      TariffType.AD_HOC_PAYMENT
                                  )
                              );

            Assert.That(added.IsSuccess, Is.True, added.ErrorResponse);

            var answer  = new JObject(
                              new JProperty("status",      "Rejected"),
                              new JProperty("statusInfo",  new JObject(
                                  new JProperty("reasonCode",      "NoDisplay"),
                                  new JProperty("additionalInfo",  "No display for prices")
                              ))
                          );
            var along   = OnCall;

            OnCall = (action, payload, n) => action == "ChangeTransactionTariff"
                                                 ? [ new JArray(3, "{id}", answer.DeepClone()) ]
                                                 : along(action, payload, n);

            var refused = await CSMS.ChangeTransactionTariff("cs001", transactionId.ToString(), "KULANZ", "test");

            answer  = new JObject(new JProperty("status", "Accepted"));

            var taken   = await CSMS.ChangeTransactionTariff("cs001", transactionId.ToString(), "KULANZ", "test");
            var asked   = CallsOf("ChangeTransactionTariff");
            var charge  = CSMS.WebPaymentSessionById(session)!;

            Assert.Multiple(() => {

                Assert.That(refused.Taken,                                                          Is.False);
                Assert.That(refused.Status,                                                         Is.EqualTo("Rejected"));
                Assert.That(refused.Description,                                                    Does.EndWith(": NoDisplay. No display for prices."));

                Assert.That(taken.Taken,                                                            Is.True, taken.Description);
                Assert.That(asked,                                                                  Has.Length.EqualTo(2));
                Assert.That(asked[1].Value<Int64>("transactionId"),                                 Is.EqualTo(transactionId));
                Assert.That(asked[1]["tariff"]!.Value<String>("tariffId"),                          Does.StartWith("KULANZ@"));
                Assert.That(asked[1]["tariff"]?["energy"]?["prices"]?[0]?.Value<Decimal>("priceKwh"), Is.EqualTo(Math.Round(0.29m / 1.19m, 6)).Within(0.0000001m));

                Assert.That(charge.TariffChanges,                                                   Has.Count.EqualTo(1));
                Assert.That(charge.TariffChanges[0].From,                                           Is.EqualTo(charge.TariffChanges[0].Accepted));

            });

        }

        #endregion

    }

}
