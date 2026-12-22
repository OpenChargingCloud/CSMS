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

using System.Net;
using System.Text;

using Newtonsoft.Json.Linq;
using NUnit.Framework;

using cloud.charging.open.chargy;
using cloud.charging.open.chargy.Crypto;

#endregion

namespace cloud.charging.open.CSMS.Tests
{

    /// <summary>
    /// A document of OCMF as a meter signs it: a charge from one reading to
    /// another, signed with a key of Ed25519 made for the test.
    /// </summary>
    internal static class SignedOCMF
    {

        /// <summary>
        /// The document of a charge from StartKWh to StopKWh, and the public
        /// key of the meter that signed it.
        /// </summary>
        public static (String Document, Byte[] PublicKey) Of(Decimal StartKWh,
                                                             Decimal StopKWh)

            => Of(("2026-12-07T10:00:00", "B", StartKWh),
                  ("2026-12-07T11:00:00", "E", StopKWh));

        /// <summary>
        /// The document of a charge with the given readings - when, as OCMF
        /// writes it without its milliseconds and offset, which kind ("B",
        /// "T", "E") and the meter in kWh -, and the public key of the meter
        /// that signed it.
        /// </summary>
        public static (String Document, Byte[] PublicKey) Of(params (String Time, String Type, Decimal KWh)[] Readings)
        {

            var suite    = SignatureSuites.Get("Ed25519");
            var keyPair  = suite.GenerateKeyPair();

            static String ReadingOf(String Time, String Type, Decimal KWh)
                => $"{{\"TM\":\"{Time},000+0000 S\",\"TX\":\"{Type}\",\"RV\":{KWh.ToString(System.Globalization.CultureInfo.InvariantCulture)},\"RI\":\"1-b:1.8.0\",\"RU\":\"kWh\",\"ST\":\"G\"}}";

            var payload  = "{\"FV\":\"1.0\",\"GI\":\"CSMS-TEST\",\"GS\":\"GW1\",\"GV\":\"1.0\",\"PG\":\"T1\",\"MV\":\"ACME\",\"MM\":\"M1\",\"MS\":\"MS-4711\",\"MF\":\"1.0\"," +
                           "\"IS\":false,\"IT\":\"NONE\",\"ID\":\"\",\"RD\":[" +
                           String.Join(",", Readings.Select(reading => ReadingOf(reading.Time, reading.Type, reading.KWh))) +
                           "]}";

            var signature = Convert.ToHexStringLower(suite.Sign(Encoding.UTF8.GetBytes(payload), keyPair.PrivateKey));

            return ($"OCMF|{payload}|{{\"SA\":\"EdDSA-Ed25519\",\"SD\":\"{signature}\"}}",
                    keyPair.PublicKey);

        }

        /// <summary>
        /// The document of a charge from StartKWh to StopKWh signed as a meter
        /// of today signs it - ECDSA on secp256r1 -, and the meter's public key
        /// as the SubjectPublicKeyInfo printed on it, as hex.
        /// </summary>
        public static (String Document, String PublicKey) OfECDSA(Decimal StartKWh,
                                                                  Decimal StopKWh)
        {

            using var key = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);

            static String ReadingOf(String Time, String Type, Decimal KWh)
                => $"{{\"TM\":\"{Time},000+0000 S\",\"TX\":\"{Type}\",\"RV\":{KWh.ToString(System.Globalization.CultureInfo.InvariantCulture)},\"RI\":\"1-b:1.8.0\",\"RU\":\"kWh\",\"ST\":\"G\"}}";

            var payload   = "{\"FV\":\"1.0\",\"GI\":\"CSMS-TEST\",\"GS\":\"GW1\",\"GV\":\"1.0\",\"PG\":\"T1\",\"MV\":\"ACME\",\"MM\":\"M1\",\"MS\":\"MS-4711\",\"MF\":\"1.0\"," +
                            "\"IS\":false,\"IT\":\"NONE\",\"ID\":\"\",\"RD\":[" +
                            ReadingOf("2026-12-07T10:00:00", "B", StartKWh) + "," +
                            ReadingOf("2026-12-07T11:00:00", "E", StopKWh) +
                            "]}";

            var signature = Convert.ToHexString(key.SignData(Encoding.UTF8.GetBytes(payload),
                                                             System.Security.Cryptography.HashAlgorithmName.SHA256,
                                                             System.Security.Cryptography.DSASignatureFormat.Rfc3279DerSequence));

            return ($"OCMF|{payload}|{{\"SA\":\"ECDSA-secp256r1-SHA256\",\"SD\":\"{signature}\"}}",
                    Convert.ToHexString(key.ExportSubjectPublicKeyInfo()));

        }

        /// <summary>
        /// The same document, with its last reading changed after it was
        /// signed.
        /// </summary>
        public static String Tampered(String Document)

            => Document.Replace("\"TX\":\"E\",\"RV\":21", "\"TX\":\"E\",\"RV\":22");

    }


    /// <summary>
    /// What the meter signed, on the receipt of a charge paid for on the page
    /// (phase 4 of docs/WebPayment-Concept.md in CSMSCLI): the verdict of
    /// ChargyCore, the document of OCMF, and the transparency record of
    /// Chargy, which says what OCMF does not - who sold the charge, where, at
    /// which tariff and for how much.
    /// </summary>
    public class WebPaymentTransparencyTests : AWebPaymentChargingTests
    {

        #region (private) EndedSigned(Phone, Document, PublicKey)

        /// <summary>
        /// A charge of 20 kWh, paid for, stopped on the phone and ended by the
        /// station with the given document of its meter, base64 encoded as
        /// OCPP 2.1 has it, and the key - where given.
        /// </summary>
        private async Task<String> EndedSigned(HttpClient  Phone,
                                               String?     Document,
                                               Byte[]?     PublicKey)
        {

            var (session, key, _) = await Charging(Phone);

            await Post(Phone, $"api/sessions/{session}/stop", new JObject(new JProperty("key", key)));

            JObject? signed = null;

            if (Document is not null)
            {

                signed = new JObject(
                             new JProperty("signedMeterData",  Convert.ToBase64String(Encoding.UTF8.GetBytes(Document))),
                             new JProperty("encodingMethod",   "OCMF")
                         );

                if (PublicKey is not null)
                    signed.Add("publicKey", Convert.ToBase64String(PublicKey));

            }

            await TransactionEvent("Ended", 1, 21_000, TriggerReason: "RemoteStop", SignedMeterValue: signed);
            await Until(Phone, session, "ended");

            return session;

        }

        #endregion


        #region ASignedChargeIsCheckedAndOffersBothFiles()

        [Test]
        public async Task ASignedChargeIsCheckedAndOffersBothFiles()
        {

            using var phone = Phone();

            var (document, publicKey) = SignedOCMF.Of(1, 21);
            var session               = await EndedSigned(phone, document, publicKey);

            var transparency          = (await Receipt(phone, session))["transparency"] as JObject;

            Assert.That(transparency,                                         Is.Not.Null);
            Assert.That(transparency!.Value<String>("format"),                Is.EqualTo("OCMF"));
            Assert.That(transparency. Value<String>("verification"),          Is.EqualTo("ValidSignature"));
            Assert.That(transparency. Value<String>("publicKey"),             Is.EqualTo(Convert.ToBase64String(publicKey)));
            Assert.That(transparency["files"]!.Values<String>().ToArray(),    Is.EqualTo(new[] { "ocmf", "chargy" }));

            // The document, as the meter signed it.
            using (var ocmf = await phone.GetAsync($"api/sessions/{session}/receipt/ocmf"))
            {

                Assert.That(ocmf.StatusCode,                                         Is.EqualTo(HttpStatusCode.OK));
                Assert.That(ocmf.Content.Headers.ContentType?.MediaType,             Is.EqualTo("text/plain"));
                Assert.That(ocmf.Content.Headers.ContentDisposition?.DispositionType, Is.EqualTo("attachment"));
                Assert.That(ocmf.Content.Headers.ContentDisposition?.FileName?.Trim('"'), Does.EndWith(".ocmf.txt"));
                Assert.That(ocmf.Headers.CacheControl?.NoStore,                      Is.True);
                Assert.That(await ocmf.Content.ReadAsStringAsync(),                  Is.EqualTo(document));

            }

            // The transparency record of Chargy: the same document, read, and
            // who sold the charge, where, at which tariff and for how much.
            using (var chargy = await phone.GetAsync($"api/sessions/{session}/receipt/chargy"))
            {

                Assert.That(chargy.StatusCode,                                       Is.EqualTo(HttpStatusCode.OK));
                Assert.That(chargy.Content.Headers.ContentType?.MediaType,           Is.EqualTo("application/json"));
                Assert.That(chargy.Content.Headers.ContentDisposition?.FileName?.Trim('"'), Does.EndWith(".chargy"));

                var json = JObject.Parse(await chargy.Content.ReadAsStringAsync());

                Assert.That(ChargeTransparencyRecord.TryParse(json, out var record), Is.True, json.ToString());

                var charge = record!.ChargingSessions.Single();

                Assert.Multiple(() => {

                    Assert.That(charge.ChargingStationOperatorId,  Is.EqualTo($"{CSMS.PartyId.CountryCode}*{CSMS.PartyId.PartyId}"));
                    Assert.That(charge.ChargingPoolId,             Is.EqualTo("LOC1"));
                    Assert.That(charge.ChargingStationId,          Is.EqualTo("cs001"));
                    Assert.That(charge.EVSEId,                     Is.Not.Null.And.Not.Empty);
                    Assert.That(charge.TariffId,                   Is.EqualTo(TariffId));
                    Assert.That(charge.TotalCosts?.Total,          Is.EqualTo(9.8m));
                    Assert.That(charge.TotalCosts?.Currency,       Is.EqualTo("EUR"));
                    Assert.That(charge.TotalCosts?.Energy?.Value,  Is.EqualTo(9.8m));

                    Assert.That(json["chargingStationOperators"]?[0]?["chargingPools"]?[0]?["address"]?.Value<String>("city"), Is.Not.Null.And.Not.Empty);
                    Assert.That(json["chargingTariffs"]?[0]?.Value<String>("@id"),                                              Is.EqualTo(TariffId));
                    Assert.That(json["chargingTariffs"]?[0]?["elements"],                                                       Is.Not.Null);

                });

            }

        }

        #endregion

        #region AChangedReadingIsSaidToBeInvalid()

        [Test]
        public async Task AChangedReadingIsSaidToBeInvalid()
        {

            using var phone = Phone();

            var (document, publicKey) = SignedOCMF.Of(1, 21);
            var tampered              = SignedOCMF.Tampered(document);

            Assert.That(tampered, Is.Not.EqualTo(document));

            var session               = await EndedSigned(phone, tampered, publicKey);
            var verification          = (await Receipt(phone, session))["transparency"]?.Value<String>("verification");

            Assert.That(verification, Is.Not.EqualTo("ValidSignature").And.Not.Null);

            // The files are still to be had: to be checked by whoever doubts.
            using var ocmf = await phone.GetAsync($"api/sessions/{session}/receipt/ocmf");
            Assert.That(await ocmf.Content.ReadAsStringAsync(), Is.EqualTo(tampered));

        }

        #endregion

        #region ASignedChargeWithoutItsKey_IsCheckedWithTheKeyAskedFor()

        /// <summary>
        /// A signed value of OCPP 2.1 without its key - PublicKeyWithSignedMeterValue
        /// Never, after the OCA paper "Signed Meter Values in OCPP" (v1.0,
        /// 2025-02-10): the CSMS asks the station for FiscalMetering's
        /// PublicKey at the EVSE before it settles the charge, and checks the
        /// document with the key it is told. Asked for one it has not, the
        /// station's answer leaves it unchecked.
        /// </summary>
        [TestCase(true)]
        [TestCase(false)]
        public async Task ASignedChargeWithoutItsKey_IsCheckedWithTheKeyAskedFor(Boolean Known)
        {

            using var phone = Phone();

            var (document, spki) = SignedOCMF.OfECDSA(1, 21);

            var asked = new List<JObject>();

            var (session, key, _) = await Charging(phone);

            // After Charging: paying makes the station go along anew.
            var goesAlong = OnCall;

            OnCall = (action, payload, n) => {

                if (action != "GetVariables")
                    return goesAlong(action, payload, n);

                asked.Add(payload);

                var data = (JObject) payload["getVariableData"]![0]!;

                return [ new JArray(3, "{id}", new JObject(new JProperty("getVariableResult", new JArray(Known
                             ? new JObject(new JProperty("attributeStatus",  "Accepted"),
                                           new JProperty("component",        data["component"]),
                                           new JProperty("variable",         data["variable"]),
                                           new JProperty("attributeValue",   Convert.ToBase64String(Encoding.UTF8.GetBytes("oca:base16:asn1:" + spki))))
                             : new JObject(new JProperty("attributeStatus",  "UnknownComponent"),
                                           new JProperty("component",        data["component"]),
                                           new JProperty("variable",         data["variable"])))))) ];

            };

            await Post(phone, $"api/sessions/{session}/stop", new JObject(new JProperty("key", key)));

            await TransactionEvent("Ended", 1, 21_000, TriggerReason: "RemoteStop",
                                   SignedMeterValue: new JObject(new JProperty("signedMeterData",  Convert.ToBase64String(Encoding.UTF8.GetBytes(document))),
                                                                 new JProperty("encodingMethod",   "OCMF")));
            await Until(phone, session, "ended");

            var transparency = (await Receipt(phone, session))["transparency"] as JObject;

            Assert.That(asked,                                                              Has.Count.EqualTo(1), "the key was not asked for once");
            Assert.That(asked[0]["getVariableData"]?[0]?["component"]?.Value<String>("name"),           Is.EqualTo("FiscalMetering"));
            Assert.That(asked[0]["getVariableData"]?[0]?["component"]?["evse"]?.Value<Int32>("id"),     Is.EqualTo(1));
            Assert.That(asked[0]["getVariableData"]?[0]?["variable"]?.Value<String>("name"),            Is.EqualTo("PublicKey"));
            Assert.That(transparency!.Value<String>("verification"),                        Is.EqualTo(Known ? "ValidSignature" : "PublicKeyNotFound"));

            if (Known)
                Assert.That(transparency.Value<String>("publicKey"),                        Is.EqualTo(spki));

        }

        #endregion

        #region AChargeWithoutASignatureSaysSo()

        [Test]
        public async Task AChargeWithoutASignatureSaysSo()
        {

            using var phone = Phone();

            var session  = await EndedSigned(phone, null, null);
            var receipt  = await Receipt(phone, session);

            Assert.That(receipt.ContainsKey("transparency"),             Is.True);
            Assert.That(receipt["transparency"]!.Type,                   Is.EqualTo(JTokenType.Null));

            foreach (var file in new[] { "ocmf", "chargy" })
            {
                using var response = await phone.GetAsync($"api/sessions/{session}/receipt/{file}");
                Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.NotFound), file);
            }

        }

        #endregion

        #region TheFilesAreOnlyForAChargeThatEnded()

        [Test]
        public async Task TheFilesAreOnlyForAChargeThatEnded()
        {

            using var phone = Phone();

            var (session, _, _) = await Charging(phone);

            foreach (var path in new[] { $"api/sessions/{session}/receipt/ocmf",
                                         $"api/sessions/{session}/receipt/chargy",
                                         $"api/sessions/{session}/receipt/other",
                                         "api/sessions/nosuchsession/receipt/ocmf" })
            {
                using var response = await phone.GetAsync(path);
                Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.NotFound), path);
            }

        }

        #endregion

    }


    /// <summary>
    /// The CSMS stopped while an end waited for the key of the meter, as a
    /// crash leaves it: written down, not settled. Started anew, it asks again
    /// once the station is back - or settles without the key where the
    /// station is not back in time.
    /// </summary>
    public class WebPaymentKeyAfterARestartTests : AWebPaymentChargingTests
    {

        private readonly TestClock clock = new (DateTimeOffset.UtcNow);

        protected override TimeProvider? Clock
            => clock;

        #region (private) CrashedWhileTheKeyWasAskedFor(Spki)

        /// <summary>
        /// A charge of 20 kWh that ended signed without the key, and the file
        /// of the sessions as it was while the key was asked for. The CSMS is
        /// let settle it without the key meanwhile, and started anew with the
        /// file as it was.
        /// </summary>
        private async Task<String> CrashedWhileTheKeyWasAskedFor(String Document)
        {

            var file   = Path.Combine(Directory, CSMS.WebPaymentsDirectoryName, CSMS.WebPaymentSessionsFileName);
            var held   = new ManualResetEventSlim();
            var asked  = 0;

            String session, crashed;

            using (var phone = Phone())
            {

                (session, var key, _) = await Charging(phone);

                var goesAlong = OnCall;

                OnCall = (action, payload, n) => {

                    if (action != "GetVariables")
                        return goesAlong(action, payload, n);

                    Interlocked.Increment(ref asked);
                    held.Wait(TimeSpan.FromSeconds(20));
                    return [];

                };

                await Post(phone, $"api/sessions/{session}/stop", new JObject(new JProperty("key", key)));

                await TransactionEvent("Ended", 1, 21_000, TriggerReason: "RemoteStop",
                                       SignedMeterValue: new JObject(new JProperty("signedMeterData",  Convert.ToBase64String(Encoding.UTF8.GetBytes(Document))),
                                                                     new JProperty("encodingMethod",   "OCMF")));

                await StationsAtLocations.Until(() => Volatile.Read(ref asked) == 1, "the key was never asked for");

                crashed = File.ReadAllText(file);
                Assert.That(crashed, Does.Contain("keylessEnd"), "the end that waits for the key was not written down");

                held.Set();
                await Until(phone, session, "ended");

            }

            await RestartTheCSMS(WhileStopped: () => File.WriteAllText(file, crashed));

            return session;

        }

        #endregion


        #region TheStationBack_IsAskedAgain_AndTheChargeSettled()

        [Test]
        public async Task TheStationBack_IsAskedAgain_AndTheChargeSettled()
        {

            var (document, spki) = SignedOCMF.OfECDSA(1, 21);

            var session  = await CrashedWhileTheKeyWasAskedFor(document);
            var asked    = new List<JObject>();

            using var phone = Phone();

            Assert.That((await Get(phone, $"api/sessions/{session}")).Value<String>("state"), Is.Not.EqualTo("ended"), "the end was settled without asking again");

            await ReconnectTheStation((action, payload, n) => {

                if (action != "GetVariables")
                    return [];

                lock (asked)
                    asked.Add(payload);

                var data = (JObject) payload["getVariableData"]![0]!;

                return [ new JArray(3, "{id}", new JObject(new JProperty("getVariableResult", new JArray(
                             new JObject(new JProperty("attributeStatus",  "Accepted"),
                                         new JProperty("component",        data["component"]),
                                         new JProperty("variable",         data["variable"]),
                                         new JProperty("attributeValue",   Convert.ToBase64String(Encoding.UTF8.GetBytes("oca:base16:asn1:" + spki)))))))) ];

            });

            await Until(phone, session, "ended");

            var receipt       = await Receipt(phone, session);
            var transparency  = receipt["transparency"] as JObject;

            Assert.That(asked,                                               Has.Count.EqualTo(1), "the key was not asked for again once");
            Assert.That(transparency!.Value<String>("verification"),         Is.EqualTo("ValidSignature"));
            Assert.That(transparency.Value<String>("publicKey"),             Is.EqualTo(spki));
            Assert.That(receipt.Value<Decimal>("energyKWh"),                 Is.EqualTo(20m));

            await StationsAtLocations.Until(() => CSMS.WebPaymentSessionById(session)?.CaptureState == WebPayments.WebPaymentCaptures.Captured,
                                            "the money was never taken");

        }

        #endregion

        #region TheStationNotBack_LeavesTheChargeSettledWithoutTheKey()

        [Test]
        public async Task TheStationNotBack_LeavesTheChargeSettledWithoutTheKey()
        {

            var (document, _) = SignedOCMF.OfECDSA(1, 21);

            var session = await CrashedWhileTheKeyWasAskedFor(document);

            using var phone = Phone();

            // Found by a sweep, and waited for.
            await Task.Delay(1_500);
            Assert.That((await Get(phone, $"api/sessions/{session}")).Value<String>("state"), Is.Not.EqualTo("ended"), "the end was settled before the station had its time");

            clock.Advance(CSMS.MetersKeyAfterARestart);

            await Until(phone, session, "ended");

            var transparency = (await Receipt(phone, session))["transparency"] as JObject;

            Assert.That(transparency!.Value<String>("verification"),  Is.EqualTo("PublicKeyNotFound"));

        }

        #endregion

    }

}
