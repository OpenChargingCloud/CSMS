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

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;

using cloud.charging.open.protocols.OCPI;

using cloud.charging.open.CSMS.WebPayments;

using V = cloud.charging.open.protocols.OCPIv2_3_0;

#endregion

namespace cloud.charging.open.CSMS.Tests
{

    #region (static) Tariffs

    /// <summary>
    /// Ad hoc tariffs of OCPI 2.3.0 for the tests of a charge given another
    /// tariff while it runs.
    /// </summary>
    internal static class Tariffs
    {

        public static V.Tariff Tariff(IEnumerable<V.TariffElement>  Elements,
                                      String                        Id           = "ADHOC",
                                      V.PriceLimit?                 MinPrice     = null,
                                      V.PriceLimit?                 MaxPrice     = null,
                                      V.TaxIncluded                 TaxIncluded  = V.TaxIncluded.Yes,
                                      Currency?                     Currency     = null,
                                      Int32                         Version      = 1)

            => new (CountryCode.Parse("DE"),
                    Party_Id.Parse("GEF"),
                    Tariff_Id.Parse(Id),
                    Currency ?? org.GraphDefined.Vanaheimr.Illias.Currency.EUR,
                    Elements,
                    TaxIncluded,
                    TariffType.AD_HOC_PAYMENT,
                    MinPrice:     MinPrice,
                    MaxPrice:     MaxPrice,
                    LastUpdated:  DateTimeOffset.Parse("2026-12-01T00:00:00Z").AddMinutes(Version));

        public static V.TariffElement Element(V.TariffRestrictions?      Restrictions,
                                              params V.PriceComponent[]  Prices)

            => new (Prices, Restrictions);

        public static V.PriceComponent Price(TariffDimension  Dimension,
                                             Decimal          Amount,
                                             Decimal?         VAT       = 19m,
                                             UInt32           StepSize  = 1)

            => new (Dimension, Amount, VAT, StepSize);

        /// <summary>
        /// A price of the energy alone, VAT included.
        /// </summary>
        public static V.Tariff PerKWh(Decimal  Amount,
                                      Int32    Version  = 1,
                                      String   Id       = "ADHOC")

            => Tariff([ Element(null, Price(TariffDimension.ENERGY, Amount)) ], Id, Version: Version);

    }

    #endregion


    #region CheaperTariffTests

    /// <summary>
    /// A changed tariff is given to a charge under way by itself where it is
    /// cheaper: the same tariff at lower prices, and nothing else.
    /// </summary>
    [TestFixture]
    public class CheaperTariffTests
    {

        #region ALowerPriceIsCheaper_TheSameOrAHigherOneIsNot()

        [Test]
        public void ALowerPriceIsCheaper_TheSameOrAHigherOneIsNot()
        {

            Assert.Multiple(() => {
                Assert.That(CheaperTariff.IsCheaper(Tariffs.PerKWh(0.39m, 2), Tariffs.PerKWh(0.49m)), Is.True);
                Assert.That(CheaperTariff.IsCheaper(Tariffs.PerKWh(0.49m, 2), Tariffs.PerKWh(0.49m)), Is.False, "the same price");
                Assert.That(CheaperTariff.IsCheaper(Tariffs.PerKWh(0.59m, 2), Tariffs.PerKWh(0.49m)), Is.False, "a higher price");
            });

        }

        #endregion

        #region OneLowerAndOneHigherPrice_IsNotCheaper()

        [Test]
        public void OneLowerAndOneHigherPrice_IsNotCheaper()
        {

            var old  = Tariffs.Tariff([ Tariffs.Element(null, Tariffs.Price(TariffDimension.ENERGY, 0.49m), Tariffs.Price(TariffDimension.TIME, 1.20m)) ]);
            var @new = Tariffs.Tariff([ Tariffs.Element(null, Tariffs.Price(TariffDimension.ENERGY, 0.39m), Tariffs.Price(TariffDimension.TIME, 1.80m)) ], Version: 2);

            Assert.That(CheaperTariff.IsCheaper(@new, old), Is.False);

        }

        #endregion

        #region ATariffBuiltOtherwise_IsNotCompared()

        /// <summary>
        /// Another restriction, another dimension, another VAT, a larger step
        /// size, another currency: whether it is cheaper depends on how the
        /// charge goes on.
        /// </summary>
        [Test]
        public void ATariffBuiltOtherwise_IsNotCompared()
        {

            var old = Tariffs.PerKWh(0.49m);

            Assert.Multiple(() => {

                Assert.That(CheaperTariff.IsCheaper(Tariffs.Tariff([ Tariffs.Element(new V.TariffRestrictions(MaxkWh: 10m), Tariffs.Price(TariffDimension.ENERGY, 0.39m)) ], Version: 2), old),
                            Is.False, "another restriction");

                Assert.That(CheaperTariff.IsCheaper(Tariffs.Tariff([ Tariffs.Element(null, Tariffs.Price(TariffDimension.ENERGY, 0.39m), Tariffs.Price(TariffDimension.FLAT, 0.10m)) ], Version: 2), old),
                            Is.False, "another dimension");

                Assert.That(CheaperTariff.IsCheaper(Tariffs.Tariff([ Tariffs.Element(null, Tariffs.Price(TariffDimension.ENERGY, 0.39m, VAT: 7m)) ], Version: 2), old),
                            Is.False, "another VAT");

                Assert.That(CheaperTariff.IsCheaper(Tariffs.Tariff([ Tariffs.Element(null, Tariffs.Price(TariffDimension.ENERGY, 0.39m, StepSize: 1000)) ], Version: 2), old),
                            Is.False, "a larger step size");

                Assert.That(CheaperTariff.IsCheaper(Tariffs.Tariff([ Tariffs.Element(null, Tariffs.Price(TariffDimension.ENERGY, 0.39m)) ], Currency: Currency.USD, Version: 2), old),
                            Is.False, "another currency");

            });

        }

        #endregion

        #region TheLimits_LowerOrGoneIsCheaper()

        /// <summary>
        /// A least price lower or gone, a most price lower or new: cheaper. A
        /// least price new, or a most price gone: not.
        /// </summary>
        [Test]
        public void TheLimits_LowerOrGoneIsCheaper()
        {

            var element = Tariffs.Element(null, Tariffs.Price(TariffDimension.ENERGY, 0.49m));

            V.Tariff With(V.PriceLimit? Min, V.PriceLimit? Max, Int32 Version)
                => Tariffs.Tariff([ element ], MinPrice: Min, MaxPrice: Max, Version: Version);

            var five   = new V.PriceLimit(5m, 5.95m);
            var three  = new V.PriceLimit(3m, 3.57m);

            Assert.Multiple(() => {
                Assert.That(CheaperTariff.IsCheaper(With(three, null, 2), With(five,  null, 1)), Is.True,  "a lower least price");
                Assert.That(CheaperTariff.IsCheaper(With(null,  null, 2), With(five,  null, 1)), Is.True,  "no least price any more");
                Assert.That(CheaperTariff.IsCheaper(With(five,  null, 2), With(null,  null, 1)), Is.False, "a new least price");
                Assert.That(CheaperTariff.IsCheaper(With(null, three, 2), With(null,  five, 1)), Is.True,  "a lower most price");
                Assert.That(CheaperTariff.IsCheaper(With(null,  five, 2), With(null,  null, 1)), Is.True,  "a new most price");
                Assert.That(CheaperTariff.IsCheaper(With(null,  null, 2), With(null,  five, 1)), Is.False, "no most price any more");
            });

        }

        #endregion

    }

    #endregion

    #region TransactionTariffSettlementTests

    /// <summary>
    /// A charge given another tariff while it ran: each tariff prices it from
    /// the signed reading at its change.
    /// </summary>
    [TestFixture]
    public class TransactionTariffSettlementTests
    {

        #region Data

        private static readonly DateTimeOffset  start  = new (2026, 12, 10, 21, 0, 0, TimeSpan.Zero);

        #endregion

        #region EachTariff_FromTheSignedReadingAtItsChange()

        /// <summary>
        /// 50 cents until the change an hour in, 30 after it: the station said
        /// the change a second after the meter signed its reading, and the
        /// reading is where the new tariff begins.
        /// </summary>
        [Test]
        public void EachTariff_FromTheSignedReadingAtItsChange()
        {

            var first   = Tariffs.PerKWh(0.50m);
            var second  = Tariffs.PerKWh(0.30m, Version: 2);

            var settlement = WebPaymentSettlement.Settle([ (start, first), (start + TimeSpan.FromHours(1) + TimeSpan.FromSeconds(1), second) ],
                                                         TimeZoneInfo.Utc,
                                                         start,
                                                         start + TimeSpan.FromHours(2),
                                                         [
                                                             new ChargeSample(start + TimeSpan.FromHours(1), 11_000, null, Signed: true),
                                                             new ChargeSample(start + TimeSpan.FromHours(2), 22_000, null, Signed: true)
                                                         ]);

            Assert.Multiple(() => {

                Assert.That(settlement.BillingErrors,        Is.Empty);
                Assert.That(settlement.Lines,                Has.Count.EqualTo(2));

                Assert.That(settlement.Lines[0].Tariff,      Is.EqualTo(0));
                Assert.That(settlement.Lines[0].Quantity,    Is.EqualTo(11m));
                Assert.That(settlement.Lines[0].UnitPrice,   Is.EqualTo(0.50m));
                Assert.That(settlement.Lines[0].Gross,       Is.EqualTo(5.50m));

                Assert.That(settlement.Lines[1].Tariff,      Is.EqualTo(1));
                Assert.That(settlement.Lines[1].Quantity,    Is.EqualTo(11m));
                Assert.That(settlement.Lines[1].UnitPrice,   Is.EqualTo(0.30m));
                Assert.That(settlement.Lines[1].Gross,       Is.EqualTo(3.30m));

                Assert.That(settlement.Gross,                Is.EqualTo(8.80m));

                Assert.That(settlement.Tariffs,              Has.Count.EqualTo(2));
                Assert.That(settlement.Tariffs![0].From,     Is.EqualTo(start));
                Assert.That(settlement.Tariffs[0].Id,        Is.EqualTo(DefaultTariff.IdOf(first)));
                Assert.That(settlement.Tariffs[1].From,      Is.EqualTo(start + TimeSpan.FromHours(1)), "at the signed reading");
                Assert.That(settlement.Tariffs[1].Id,        Is.EqualTo(DefaultTariff.IdOf(second)));

                // What each held for: the charging periods of a record.
                Assert.That(settlement.Tariffs[0].EnergyWh,  Is.EqualTo(11_000m));
                Assert.That(settlement.Tariffs[0].Duration,  Is.EqualTo(TimeSpan.FromHours(1)));
                Assert.That(settlement.Tariffs[1].EnergyWh,  Is.EqualTo(11_000m));
                Assert.That(settlement.Tariffs[1].Duration,  Is.EqualTo(TimeSpan.FromHours(1)));

                var json = settlement.ToJSON();
                Assert.That(json["tariffs"]?.Count(),                 Is.EqualTo(2));
                Assert.That(json["tariffs"]?[1]?.Value<Decimal>("energyWh"), Is.EqualTo(11_000m));
                Assert.That(json["lines"]?[1]?.Value<Int32>("tariff"), Is.EqualTo(1));

            });

        }

        #endregion

        #region TheReadingAtTheChange_IsTheFirstAtOrAfterTheMomentTheStationSays()

        /// <summary>
        /// As a real station and its meter had it, a change by hand within the
        /// first second of a charge: the meter signed its start 0.178 s in, its
        /// reading at the change 0.963 s in, its end 1.347 s in - and the
        /// station said the change was read 0.418 s in, the reading's moment to
        /// the second. Nearer to that moment is the start's reading; at the
        /// change is the one after it.
        /// </summary>
        [Test]
        public void TheReadingAtTheChange_IsTheFirstAtOrAfterTheMomentTheStationSays()
        {

            var first   = Tariffs.PerKWh(0.50m);
            var second  = Tariffs.PerKWh(0.30m, Version: 2);

            var began   = start + TimeSpan.FromMilliseconds(582);

            var settlement = WebPaymentSettlement.Settle([ (began, first), (began + TimeSpan.FromMilliseconds(418), second) ],
                                                         TimeZoneInfo.Utc,
                                                         began,
                                                         began + TimeSpan.FromMilliseconds(1350),
                                                         [
                                                             new ChargeSample(began + TimeSpan.FromMilliseconds( 178),      0, null, Signed: true),
                                                             new ChargeSample(began + TimeSpan.FromMilliseconds( 963),  2_500, null, Signed: true),
                                                             new ChargeSample(began + TimeSpan.FromMilliseconds(1347), 12_500, null, Signed: true)
                                                         ]);

            Assert.Multiple(() => {

                Assert.That(settlement.BillingErrors,        Is.Empty);
                Assert.That(settlement.Lines,                Has.Count.EqualTo(2));

                Assert.That(settlement.Lines[0].Tariff,      Is.EqualTo(0));
                Assert.That(settlement.Lines[0].Quantity,    Is.EqualTo(2.5m));
                Assert.That(settlement.Lines[0].UnitPrice,   Is.EqualTo(0.50m));

                Assert.That(settlement.Lines[1].Tariff,      Is.EqualTo(1));
                Assert.That(settlement.Lines[1].Quantity,    Is.EqualTo(10m));
                Assert.That(settlement.Lines[1].UnitPrice,   Is.EqualTo(0.30m));

                Assert.That(settlement.Tariffs![1].From,     Is.EqualTo(began + TimeSpan.FromMilliseconds(963)), "not at the reading at the change");

            });

        }

        #endregion

        #region TheReadingTheMeterSignedAtTheChange_EvenWhereTheStationSaysAMomentBeforeTheStart()

        /// <summary>
        /// As a real station and its meter had it, the whole charge within one
        /// second: the station said the change was read at the second before
        /// the start - and the start's reading, the one at the change and the
        /// end's all lie within two seconds after that. The tariff it was paid
        /// for at is still the first, and the change is at the reading the
        /// meter signed as its reading at a change (OCMF "T").
        /// </summary>
        [Test]
        public void TheReadingTheMeterSignedAtTheChange_EvenWhereTheStationSaysAMomentBeforeTheStart()
        {

            var first   = Tariffs.PerKWh(0.50m);
            var second  = Tariffs.PerKWh(0.30m, Version: 2);

            var began   = start + TimeSpan.FromMilliseconds(370);

            var settlement = WebPaymentSettlement.Settle([ (began, first), (start, second) ],
                                                         TimeZoneInfo.Utc,
                                                         began,
                                                         began + TimeSpan.FromMilliseconds(473),
                                                         [
                                                             new ChargeSample(began + TimeSpan.FromMilliseconds(103),      0, null, Signed: true),
                                                             new ChargeSample(began + TimeSpan.FromMilliseconds(250),  2_500, null, Signed: true, AtAChange: true),
                                                             new ChargeSample(began + TimeSpan.FromMilliseconds(450), 12_500, null, Signed: true)
                                                         ]);

            Assert.Multiple(() => {

                Assert.That(settlement.BillingErrors,        Is.Empty);
                Assert.That(settlement.Lines,                Has.Count.EqualTo(2));

                Assert.That(settlement.Lines[0].Tariff,      Is.EqualTo(0));
                Assert.That(settlement.Lines[0].Quantity,    Is.EqualTo(2.5m));
                Assert.That(settlement.Lines[0].UnitPrice,   Is.EqualTo(0.50m));

                Assert.That(settlement.Lines[1].Tariff,      Is.EqualTo(1));
                Assert.That(settlement.Lines[1].Quantity,    Is.EqualTo(10m));
                Assert.That(settlement.Lines[1].UnitPrice,   Is.EqualTo(0.30m));

                Assert.That(settlement.Tariffs![0].Id,       Is.EqualTo(DefaultTariff.IdOf(first)),  "the tariff it was paid for at is not the first");
                Assert.That(settlement.Tariffs[0].From,      Is.EqualTo(began));
                Assert.That(settlement.Tariffs[1].From,      Is.EqualTo(began + TimeSpan.FromMilliseconds(250)), "not at the reading at the change");

            });

        }

        #endregion

        #region ThePayloadOfASignedDocument_HoldsTheBarsOfItsTariffText()

        /// <summary>
        /// The tariff text of a charge whose tariff changed holds the tariffs
        /// of its periods, separated by a bar (OCMF "TT"): the payload of the
        /// document is read by the depth of its braces, not split at its bars.
        /// </summary>
        [Test]
        public void ThePayloadOfASignedDocument_HoldsTheBarsOfItsTariffText()
        {

            var payload   = "{\"FV\":\"1.1\",\"TT\":\"001;EUR;0;49;0;0|001;EUR;0;39;0;0\",\"ID\":\"a \\\"}\\\" b\",\"RD\":[{\"TX\":\"B\"},{\"TX\":\"T\"},{\"TX\":\"E\"}]}";
            var document  = $"OCMF|{payload}|{{\"SA\":\"ECDSA-secp256r1-SHA256\",\"SD\":\"3045\"}}";

            Assert.Multiple(() => {
                Assert.That(CSMS.PayloadOf(document),  Is.EqualTo(payload));
                Assert.That(CSMS.PayloadOf("OCMF|"),   Is.Null);
            });

        }

        #endregion

        #region WithoutASignedReadingAtTheChange_TheLowerPrice_AndABillingError()

        /// <summary>
        /// No reading the meter signed at the change: what flowed before it
        /// and after it is not known - not worked out, but all of it at the
        /// lower price, and a billing error that says so.
        /// </summary>
        [Test]
        public void WithoutASignedReadingAtTheChange_TheLowerPrice_AndABillingError()
        {

            var settlement = WebPaymentSettlement.Settle([ (start, Tariffs.PerKWh(0.50m)), (start + TimeSpan.FromHours(1), Tariffs.PerKWh(0.30m, Version: 2)) ],
                                                         TimeZoneInfo.Utc,
                                                         start,
                                                         start + TimeSpan.FromHours(2),
                                                         [
                                                             new ChargeSample(start + TimeSpan.FromHours(1), 11_000, null),
                                                             new ChargeSample(start + TimeSpan.FromHours(2), 22_000, null)
                                                         ]);

            var error = settlement.BillingErrors.Single();

            Assert.Multiple(() => {
                Assert.That(settlement.Lines.Single().Quantity,   Is.EqualTo(22m));
                Assert.That(settlement.Lines.Single().UnitPrice,  Is.EqualTo(0.30m));
                Assert.That(settlement.Lines.Single().Tariff,     Is.EqualTo(1));
                Assert.That(settlement.Gross,                     Is.EqualTo(6.60m));
                Assert.That(error.Prices,                         Is.EqualTo(new[] { 0.30m, 0.50m }));
                Assert.That(error.Billed,                         Is.EqualTo(0.30m));
            });

        }

        #endregion

        #region FlatOnceByTheFirst_TheLowestLimitsThatHold()

        /// <summary>
        /// The flat price once, by the tariff of the start. A least price only
        /// where every tariff has one - the second has none -, the most price
        /// the lowest there is: the second's.
        /// </summary>
        [Test]
        public void FlatOnceByTheFirst_TheLowestLimitsThatHold()
        {

            var first   = Tariffs.Tariff([ Tariffs.Element(null, Tariffs.Price(TariffDimension.ENERGY, 0.50m), Tariffs.Price(TariffDimension.FLAT, 1.00m)) ],
                                         MinPrice: new V.PriceLimit(20.00m, 23.80m),
                                         MaxPrice: new V.PriceLimit(100.00m, 119.00m));

            var second  = Tariffs.Tariff([ Tariffs.Element(null, Tariffs.Price(TariffDimension.ENERGY, 0.30m), Tariffs.Price(TariffDimension.FLAT, 2.00m)) ],
                                         MaxPrice: new V.PriceLimit(5.00m, 5.95m),
                                         Version:  2);

            var settlement = WebPaymentSettlement.Settle([ (start, first), (start + TimeSpan.FromHours(1), second) ],
                                                         TimeZoneInfo.Utc,
                                                         start,
                                                         start + TimeSpan.FromHours(2),
                                                         [
                                                             new ChargeSample(start + TimeSpan.FromHours(1), 11_000, null, Signed: true),
                                                             new ChargeSample(start + TimeSpan.FromHours(2), 22_000, null, Signed: true)
                                                         ]);

            var flat = settlement.Lines.Single(line => line.Dimension == "FLAT");

            Assert.Multiple(() => {
                Assert.That(flat.UnitPrice,                                                      Is.EqualTo(1.00m));
                Assert.That(flat.Tariff,                                                         Is.EqualTo(0));
                Assert.That(settlement.Lines.Any(line => line.Dimension == "MIN_PRICE"),         Is.False, "the second tariff has no least price");
                Assert.That(settlement.Lines.Single(line => line.Dimension == "MAX_PRICE").Gross, Is.EqualTo(5.95m - 9.80m));
                Assert.That(settlement.Gross,                                                    Is.EqualTo(5.95m));
                Assert.That(settlement.Net,                                                      Is.EqualTo(5.00m));
            });

        }

        #endregion

        #region OneTariff_SaysNoTariffs()

        [Test]
        public void OneTariff_SaysNoTariffs()
        {

            var settlement = WebPaymentSettlement.Settle(Tariffs.PerKWh(0.50m), TimeZoneInfo.Utc, start, start + TimeSpan.FromHours(1),
                                                         [ new ChargeSample(start + TimeSpan.FromHours(1), 10_000, null) ]);

            Assert.Multiple(() => {
                Assert.That(settlement.Tariffs,                     Is.Empty);
                Assert.That(settlement.Lines.Single().Tariff,       Is.Null);
                Assert.That(settlement.ToJSON().ContainsKey("tariffs"), Is.False);
                Assert.That(settlement.Lines.Single().ToJSON().ContainsKey("tariff"), Is.False);
            });

        }

        #endregion

        #region AChangeIsKeptOnDisk()

        /// <summary>
        /// A session written to disk and read again has its tariff changes,
        /// and the tariff it is under now.
        /// </summary>
        [Test]
        public void AChangeIsKeptOnDisk()
        {

            var paid     = Tariffs.PerKWh(0.49m);
            var cheaper  = Tariffs.PerKWh(0.39m, Version: 2);

            var session  = new WebPaymentSession("S1", "DE*GEF*S1", "cs001", 1, start, start + TimeSpan.FromDays(1)) {
                               State       = WebPaymentState.Charging,
                               TariffOCPI  = paid.ToJSON(),
                               Started     = start
                           };

            session.TariffChanges.Add(new WebPaymentTariffChange(start + TimeSpan.FromMinutes(30), "cheaper", cheaper.ToJSON(), new JObject(new JProperty("id", "ADHOC")), DefaultTariff.IdOf(cheaper)) {
                                          Accepted  = start + TimeSpan.FromMinutes(30) + TimeSpan.FromSeconds(1),
                                          ReadAt    = start + TimeSpan.FromMinutes(30) + TimeSpan.FromMilliseconds(500)
                                      });

            Assert.That(WebPaymentSession.TryParse(session.ToJSON(), out var read), Is.True);

            var change = read!.TariffChanges.Single();

            Assert.Multiple(() => {
                Assert.That(change.Why,                          Is.EqualTo("cheaper"));
                Assert.That(change.TariffId,                     Is.EqualTo(DefaultTariff.IdOf(cheaper)));
                Assert.That(change.From,                         Is.EqualTo(start + TimeSpan.FromMinutes(30) + TimeSpan.FromMilliseconds(500)), "from the reading");
                Assert.That(change.Parsed?.TariffElements.Single().PriceComponents.Single().Price, Is.EqualTo(0.39m));
                Assert.That(read.TariffOCPINow,                  Is.EqualTo(cheaper.ToJSON()).Using<JToken>((a, b) => JToken.DeepEquals(a, b)));
            });

        }

        #endregion

    }

    #endregion

    #region TransactionTariffOverOCPPTests

    /// <summary>
    /// A charge paid for on the page is given another tariff while it runs:
    /// by itself where the tariff of its EVSE became cheaper, and by hand.
    /// </summary>
    [TestFixture]
    public class TransactionTariffOverOCPPTests : AWebPaymentChargingTests
    {

        #region (private) TheStationTakesTariffs(Status, StatusInfo = null)

        /// <summary>
        /// The station goes along with a charge, and answers a new tariff for
        /// it as said, with why, if given.
        /// </summary>
        private void TheStationTakesTariffs(String Status = "Accepted", JObject? StatusInfo = null)
        {

            var along  = OnCall;
            var answer = new JObject(new JProperty("status", Status));

            if (StatusInfo is not null)
                answer.Add("statusInfo", StatusInfo);

            OnCall = (action, payload, n) => action == "ChangeTransactionTariff"
                                                 ? [ new JArray(3, "{id}", answer.DeepClone()) ]
                                                 : along(action, payload, n);

        }

        #endregion

        #region (private) PriceOf(Price, Version) / AnotherTariff(Id, Price)

        /// <summary>
        /// The ad hoc tariff of the EVSE, changed to the given price.
        /// </summary>
        private async Task PriceOf(Decimal Price)
        {

            var changed = await StationsAtLocations.Of(CSMS).CommonAPI.AddOrUpdateTariff(
                                    new V.Tariff(
                                        CSMS.PartyId.CountryCode,
                                        CSMS.PartyId.PartyId,
                                        Tariff_Id.Parse(TariffId),
                                        Currency.EUR,
                                        [ new V.TariffElement(new V.PriceComponent(TariffDimension.ENERGY, Price, 19m)) ],
                                        V.TaxIncluded.Yes,
                                        TariffType.AD_HOC_PAYMENT,
                                        LastUpdated: DateTimeOffset.UtcNow.AddMinutes(1)
                                    )
                                );

            Assert.That(changed.IsSuccess, Is.True, changed.ErrorResponse);

        }

        /// <summary>
        /// Another tariff of this CSMS, named by no EVSE.
        /// </summary>
        private async Task AnotherTariff(String Id, Decimal Price, Currency? Currency = null)
        {

            var added = await StationsAtLocations.Of(CSMS).CommonAPI.AddTariff(
                                  new V.Tariff(
                                      CSMS.PartyId.CountryCode,
                                      CSMS.PartyId.PartyId,
                                      Tariff_Id.Parse(Id),
                                      Currency ?? org.GraphDefined.Vanaheimr.Illias.Currency.EUR,
                                      [ new V.TariffElement(new V.PriceComponent(TariffDimension.ENERGY, Price, 19m)) ],
                                      V.TaxIncluded.Yes,
                                      TariffType.AD_HOC_PAYMENT
                                  )
                              );

            Assert.That(added.IsSuccess, Is.True, added.ErrorResponse);

        }

        #endregion

        #region (private) ByHand(Admin, TariffId, TransactionId)

        private static async Task<(HttpStatusCode Status, JObject Body)> ByHand(HttpClient  Admin,
                                                                               String      TariffId,
                                                                               String      Transaction = TransactionId)
        {

            var response = await Admin.PostAsync($"/api/v1/transactions/cs001/{Transaction}/tariff",
                                                 JSONBody(new JProperty("tariffId", TariffId)));

            return (response.StatusCode, Parse(await response.Content.ReadAsStringAsync()));

        }

        #endregion


        #region ACheaperTariff_IsGivenToTheChargeUnderWay_AndHoldsFromTheReadingAtIt()

        /// <summary>
        /// The tariff of the EVSE goes down from 49 to 39 cents: the charge
        /// under way is given it, the page shows it, and it holds from when the
        /// station said its meter read at it. Without a signed document the
        /// energy around the change is not known: all of it at the lower
        /// price, and a billing error.
        /// </summary>
        [Test]
        public async Task ACheaperTariff_IsGivenToTheChargeUnderWay_AndHoldsFromTheReadingAtIt()
        {

            using var phone  = Phone();
            var (session, _, _) = await Charging(phone);

            TheStationTakesTariffs();

            await PriceOf(0.39m);

            await StationsAtLocations.Until(() => CallsOf("ChangeTransactionTariff").Length == 1,
                                            "the charge was never given the cheaper tariff");

            var asked     = CallsOf("ChangeTransactionTariff").Single();
            var tariffId  = asked["tariff"]!.Value<String>("tariffId")!;

            Assert.That(asked.Value<String>("transactionId"),                                   Is.EqualTo(TransactionId));
            Assert.That(asked["tariff"]?["energy"]?["prices"]?[0]?.Value<Decimal>("priceKwh"), Is.EqualTo(Math.Round(0.39m / 1.19m, 6)).Within(0.0000001m));

            var charge = CSMS.WebPaymentSessionById(session)!;

            await StationsAtLocations.Until(() => charge.TariffChanges.Any(change => change.Accepted.HasValue),
                                            "the station's yes was never kept");

            // Half an hour in the station says its meter read at the change;
            // the charge ends an hour in.
            var started = charge.Started!.Value;

            await TransactionEvent("Updated", 1, 6_000, TriggerReason: "TariffChanged", TariffId: tariffId, At: started + TimeSpan.FromMinutes(30));

            await StationsAtLocations.Until(() => charge.TariffChanges.Single().ReadAt.HasValue,
                                            "the reading at the change was never kept");

            var view = await Get(phone, $"api/sessions/{session}");

            Assert.That(JToken.DeepEquals(view["tariff"], charge.TariffChanges.Single().Tariff), Is.True, view.ToString());

            // Nothing more for the same tariff.
            Assert.That(await CSMS.CheaperForTheChargesUnderWay(), Is.Empty);

            await TransactionEvent("Ended", 2, 11_000, TriggerReason: "RemoteStop", At: started + TimeSpan.FromHours(1));
            var ended       = await Until(phone, session, "ended");
            var settlement  = charge.Settlement!;

            Assert.Multiple(() => {
                Assert.That(charge.TariffChanges.Single().Why,                   Is.EqualTo("cheaper"));
                Assert.That(charge.TariffChanges.Single().From,                  Is.EqualTo(started + TimeSpan.FromMinutes(30)));
                Assert.That(settlement["tariffs"]?[1]?.Value<String>("from"),    Is.EqualTo((started + TimeSpan.FromMinutes(30)).ToString("o")));
                Assert.That(settlement["tariffs"]?.Count(),                      Is.EqualTo(2));
                Assert.That(settlement["tariffs"]?[1]?.Value<String>("id"),      Is.EqualTo(tariffId));
                Assert.That(settlement["billingErrors"]?.Count(),                Is.EqualTo(1));
                Assert.That(ended["receipt"]?.Value<Decimal>("cost"),            Is.EqualTo(3.90m));
            });

        }

        #endregion

        #region ADearerTariff_WaitsForTheNextCharge()

        [Test]
        public async Task ADearerTariff_WaitsForTheNextCharge()
        {

            using var phone  = Phone();
            var (session, _, _) = await Charging(phone);

            TheStationTakesTariffs();

            await PriceOf(0.59m);

            Assert.That(await CSMS.CheaperForTheChargesUnderWay(),                Is.Empty);
            Assert.That(CallsOf("ChangeTransactionTariff"),                       Is.Empty);
            Assert.That(CSMS.WebPaymentSessionById(session)!.TariffChanges,       Is.Empty);

        }

        #endregion

        #region ByHand_TheStationTakesIt()

        /// <summary>
        /// Somebody who may run the stations gives the charge another tariff -
        /// even a dearer one.
        /// </summary>
        [Test]
        public async Task ByHand_TheStationTakesIt()
        {

            using var phone  = Phone();
            var (session, _, _) = await Charging(phone);

            TheStationTakesTariffs();

            await AnotherTariff("OTHER", 0.59m);

            using var admin = await SignedIn();

            var (status, body) = await ByHand(admin, "OTHER");

            Assert.That(status, Is.EqualTo(HttpStatusCode.OK), body.ToString());

            var change = CSMS.WebPaymentSessionById(session)!.TariffChanges.Single();

            Assert.Multiple(() => {
                Assert.That(body.Value<Boolean>("taken"),                                       Is.True);
                Assert.That(body.Value<String>("status"),                                       Is.EqualTo("Accepted"));
                Assert.That(change.Why,                                                         Is.EqualTo("operator"));
                Assert.That(change.Accepted,                                                    Is.Not.Null);
                Assert.That(CallsOf("ChangeTransactionTariff").Single()["tariff"]?["energy"]?["prices"]?[0]?.Value<Decimal>("priceKwh"),
                            Is.EqualTo(Math.Round(0.59m / 1.19m, 6)).Within(0.0000001m));
            });

            // Given, it is not given again.
            var (again, unchanged) = await ByHand(admin, "OTHER");

            Assert.That(again,                              Is.EqualTo(HttpStatusCode.Conflict));
            Assert.That(unchanged.Value<String>("status"),  Is.EqualTo("Unchanged"));
            Assert.That(CallsOf("ChangeTransactionTariff"), Has.Length.EqualTo(1));

        }

        #endregion

        #region TheChargesUnderWay_AndTheTariffsThatMayBeGiven()

        /// <summary>
        /// What the page of the charges under way shows: the charge, the
        /// tariff it is under and that it can be given another - after it was
        /// given one, that one too -, and the tariffs of this CSMS.
        /// </summary>
        [Test]
        public async Task TheChargesUnderWay_AndTheTariffsThatMayBeGiven()
        {

            using var phone  = Phone();
            await Charging(phone);

            TheStationTakesTariffs();

            await AnotherTariff("OTHER", 0.59m);

            using var admin = await SignedIn();

            var before  = await GetJSON(admin, "/api/v1/transactions");
            var charge  = (JObject) before["charges"]!.Single();

            Assert.Multiple(() => {
                Assert.That(charge.Value<String>("station"),        Is.EqualTo("cs001"));
                Assert.That(charge.Value<Int32>("evseId"),          Is.EqualTo(1));
                Assert.That(charge.Value<String>("transactionId"),  Is.EqualTo(TransactionId));
                Assert.That(charge.Value<String>("state"),          Is.EqualTo("charging"));
                Assert.That(charge.Value<String>("tariffId"),       Is.EqualTo(TariffId));
                Assert.That(charge.Value<String>("ocppVersion"),    Is.EqualTo("2.1"));
                Assert.That(charge.Value<Boolean>("canChange"),     Is.True);
                Assert.That(charge["changes"]!.Count(),             Is.EqualTo(0));
                Assert.That(before["tariffs"]!.Select(tariff => tariff.Value<String>("id")), Is.EquivalentTo(new[] { TariffId, "OTHER" }));
                Assert.That(before["tariffs"]!.Single(tariff => tariff.Value<String>("id") == "OTHER").Value<String>("prices"), Is.EqualTo("0.59 EUR/kWh"));
            });

            Assert.That((await ByHand(admin, "OTHER")).Status, Is.EqualTo(HttpStatusCode.OK));

            var after   = (JObject) (await GetJSON(admin, "/api/v1/transactions"))["charges"]!.Single();
            var change  = (JObject) after["changes"]!.Single();

            Assert.Multiple(() => {
                Assert.That(after.Value<String>("tariffId"),   Is.EqualTo("OTHER"));
                Assert.That(change.Value<String>("why"),       Is.EqualTo("operator"));
                Assert.That(change.Value<String>("tariffId"),  Does.StartWith("OTHER@"));
                Assert.That(change["accepted"],                Is.Not.Null);
            });

        }

        #endregion

        #region ByHand_ARefusedTariff_ChangesNothing()

        [Test]
        public async Task ByHand_ARefusedTariff_ChangesNothing()
        {

            using var phone  = Phone();
            var (session, _, _) = await Charging(phone);

            TheStationTakesTariffs("Rejected");

            await AnotherTariff("OTHER", 0.59m);

            using var admin = await SignedIn();

            var (status, body) = await ByHand(admin, "OTHER");

            Assert.Multiple(() => {
                Assert.That(status,                                                   Is.EqualTo(HttpStatusCode.Conflict), body.ToString());
                Assert.That(body.Value<String>("status"),                             Is.EqualTo("Rejected"));
                Assert.That(CSMS.WebPaymentSessionById(session)!.TariffChanges,       Is.Empty);
            });

        }

        #endregion

        #region ByHand_ARefusal_SaysWhyInTheStationsWords()

        /// <summary>
        /// The reason code of the station, and its own words after it: what
        /// the admin reads on the page.
        /// </summary>
        [Test]
        public async Task ByHand_ARefusal_SaysWhyInTheStationsWords()
        {

            using var phone  = Phone();
            await Charging(phone);

            TheStationTakesTariffs("Rejected", new JObject(
                                                   new JProperty("reasonCode",      "NoCurrencyChange"),
                                                   new JProperty("additionalInfo",  "The transaction is charged in USD, not in EUR")
                                               ));

            await AnotherTariff("OTHER", 0.59m);

            using var admin = await SignedIn();

            var (status, body) = await ByHand(admin, "OTHER");

            Assert.Multiple(() => {
                Assert.That(status,                                Is.EqualTo(HttpStatusCode.Conflict), body.ToString());
                Assert.That(body.Value<String>("description"),     Does.Match(@"^The station did not take the tariff 'OTHER@[^']+': NoCurrencyChange\. The transaction is charged in USD, not in EUR\.$"));
            });

        }

        #endregion

        #region ByHand_WhatCannotBeGiven_IsNotSent()

        /// <summary>
        /// No such charge, no such tariff, another currency, no tariff named:
        /// nothing is sent.
        /// </summary>
        [Test]
        public async Task ByHand_WhatCannotBeGiven_IsNotSent()
        {

            using var phone  = Phone();
            await Charging(phone);

            TheStationTakesTariffs();

            await AnotherTariff("DOLLARS", 0.39m, Currency.USD);

            using var admin = await SignedIn();

            var (noCharge,   _)         = await ByHand(admin, TariffId, "T-NONE");
            var (noTariff,   _)         = await ByHand(admin, "NONE");
            var (dollars,    inDollars) = await ByHand(admin, "DOLLARS");

            var nothing = await admin.PostAsync($"/api/v1/transactions/cs001/{TransactionId}/tariff", JSONBody());

            Assert.Multiple(() => {
                Assert.That(noCharge,                             Is.EqualTo(HttpStatusCode.NotFound));
                Assert.That(noTariff,                             Is.EqualTo(HttpStatusCode.NotFound));
                Assert.That(dollars,                              Is.EqualTo(HttpStatusCode.Conflict));
                Assert.That(inDollars.Value<String>("status"),    Is.EqualTo("OtherCurrency"));
                Assert.That(nothing.StatusCode,                   Is.EqualTo(HttpStatusCode.BadRequest));
                Assert.That(CallsOf("ChangeTransactionTariff"),   Is.Empty);
            });

        }

        #endregion

    }

    #endregion

}
