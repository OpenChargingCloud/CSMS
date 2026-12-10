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

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;

using cloud.charging.open.protocols.OCPI;

using cloud.charging.open.CSMS.WebPayments;

using V = cloud.charging.open.protocols.OCPIv2_3_0;

#endregion

namespace cloud.charging.open.CSMS.Tests
{

    /// <summary>
    /// What a charge costs by an ad hoc tariff of OCPI 2.3.0: phase 3 of
    /// docs/WebPayment-Concept.md in CSMSCLI.
    /// </summary>
    [TestFixture]
    public class WebPaymentSettlementTests
    {

        #region Data

        private static readonly DateTimeOffset  start  = new (2026, 1, 14, 21, 0, 0, TimeSpan.Zero);

        #endregion

        #region (private static) Tariff(...) / Element(...)

        private static V.Tariff Tariff(V.TaxIncluded                TaxIncluded,
                                       IEnumerable<V.TariffElement>  Elements,
                                       V.PriceLimit?                 MinPrice  = null,
                                       V.PriceLimit?                 MaxPrice  = null)

            => new (CountryCode.Parse("DE"),
                    Party_Id.Parse("GEF"),
                    Tariff_Id.Parse("ADHOC"),
                    Currency.EUR,
                    Elements,
                    TaxIncluded,
                    TariffType.AD_HOC_PAYMENT,
                    MinPrice:  MinPrice,
                    MaxPrice:  MaxPrice);

        private static V.TariffElement Element(V.TariffRestrictions?          Restrictions,
                                               params V.PriceComponent[]      Prices)

            => new (Prices, Restrictions);

        private static V.PriceComponent Price(TariffDimension  Dimension,
                                              Decimal          Amount,
                                              Decimal?         VAT       = 19m,
                                              UInt32           StepSize  = 1)

            => new (Dimension, Amount, VAT, StepSize);

        /// <summary>
        /// A charge that took the given energy evenly until its end.
        /// </summary>
        private static Settlement Evenly(V.Tariff       Tariff,
                                         TimeSpan       Duration,
                                         Decimal        EnergyWh,
                                         TimeZoneInfo?  TimeZone   = null)

            => WebPaymentSettlement.Settle(Tariff,
                                           TimeZone ?? TimeZoneInfo.Utc,
                                           start,
                                           start + Duration,
                                           [ new ChargeSample(start + Duration, EnergyWh, null) ]);

        #endregion


        #region EnergyWithTaxesIncluded()

        [Test]
        public void EnergyWithTaxesIncluded()
        {

            var settlement = Evenly(Tariff(V.TaxIncluded.Yes, [ Element(null, Price(TariffDimension.ENERGY, 0.49m)) ]),
                                    TimeSpan.FromHours(1),
                                    10_000);

            Assert.That(settlement.Lines,          Has.Count.EqualTo(1));
            Assert.That(settlement.Lines[0].Quantity,  Is.EqualTo(10m));
            Assert.That(settlement.Gross,          Is.EqualTo(4.90m));
            Assert.That(settlement.Net,            Is.EqualTo(4.12m));
            Assert.That(settlement.VAT,            Is.EqualTo(0.78m));
            Assert.That(settlement.Currency,       Is.EqualTo("EUR"));
            Assert.That(settlement.TaxIncluded,    Is.EqualTo("yes"));

            var byRate = settlement.VATByRate.Single();

            Assert.That(byRate.Rate,  Is.EqualTo(19m));
            Assert.That(byRate.VAT,   Is.EqualTo(0.78m));

        }

        #endregion

        #region EnergyWithTaxesAdded()

        [Test]
        public void EnergyWithTaxesAdded()
        {

            var settlement = Evenly(Tariff(V.TaxIncluded.No, [ Element(null, Price(TariffDimension.ENERGY, 0.40m)) ]),
                                    TimeSpan.FromHours(1),
                                    10_000);

            Assert.That(settlement.Net,    Is.EqualTo(4.00m));
            Assert.That(settlement.Gross,  Is.EqualTo(4.76m));
            Assert.That(settlement.VAT,    Is.EqualTo(0.76m));

        }

        #endregion

        #region WithoutTaxes()

        [Test]
        public void WithoutTaxes()
        {

            var settlement = Evenly(Tariff(V.TaxIncluded.NA, [ Element(null, Price(TariffDimension.ENERGY, 0.40m)) ]),
                                    TimeSpan.FromHours(1),
                                    10_000);

            Assert.That(settlement.Net,               Is.EqualTo(4.00m));
            Assert.That(settlement.Gross,             Is.EqualTo(4.00m));
            Assert.That(settlement.Lines[0].VATRate,  Is.Null);
            Assert.That(settlement.VATByRate,         Is.Empty);

        }

        #endregion

        #region ThePriceOfTheNightBeginsDuringTheCharge()

        private static V.Tariff DayAndNight

            => Tariff(V.TaxIncluded.Yes, [
                   Element(new V.TariffRestrictions(StartTime: V.Time.FromHourMin(22, 0), EndTime: V.Time.FromHourMin(6, 0)),
                           Price(TariffDimension.ENERGY, 0.30m)),
                   Element(null, Price(TariffDimension.ENERGY, 0.50m))
               ]);

        /// <summary>
        /// From 21:00 to 23:00, 11 kWh an hour, the meter signed a reading at
        /// 22:00: the first hour at the price of the day, the second at the
        /// price of the night.
        /// </summary>
        [Test]
        public void ThePriceOfTheNightBeginsDuringTheCharge()
        {

            var settlement = WebPaymentSettlement.Settle(DayAndNight, TimeZoneInfo.Utc, start, start + TimeSpan.FromHours(2), [
                                 new ChargeSample(start,                         0,      null, Signed: true),
                                 new ChargeSample(start + TimeSpan.FromHours(1), 11_000, null, Signed: true),
                                 new ChargeSample(start + TimeSpan.FromHours(2), 22_000, null, Signed: true)
                             ]);

            Assert.That(settlement.BillingErrors,  Is.Empty);
            Assert.That(settlement.Lines,  Has.Count.EqualTo(2));

            var day    = settlement.Lines.Single(line => line.Element == 1);
            var night  = settlement.Lines.Single(line => line.Element == 0);

            Assert.That(day.  Quantity,  Is.EqualTo(11m));
            Assert.That(night.Quantity,  Is.EqualTo(11m));
            Assert.That(day.  Gross,     Is.EqualTo(5.50m));
            Assert.That(night.Gross,     Is.EqualTo(3.30m));
            Assert.That(settlement.Gross, Is.EqualTo(8.80m));

        }

        /// <summary>
        /// A meter told to read at the change reads a moment after it: a
        /// second late is still the reading at the change.
        /// </summary>
        [Test]
        public void AReadingAMomentAfterTheChange_IsTheReadingAtIt()
        {

            var settlement = WebPaymentSettlement.Settle(DayAndNight, TimeZoneInfo.Utc, start, start + TimeSpan.FromHours(2), [
                                 new ChargeSample(start + TimeSpan.FromHours(1) + TimeSpan.FromSeconds(1), 11_000, null, Signed: true),
                                 new ChargeSample(start + TimeSpan.FromHours(2),                           22_000, null, Signed: true)
                             ]);

            Assert.That(settlement.BillingErrors,                                    Is.Empty);
            Assert.That(settlement.Lines.Single(line => line.Element == 1).Quantity,  Is.EqualTo(11m));
            Assert.That(settlement.Lines.Single(line => line.Element == 0).Quantity,  Is.EqualTo(11m));

        }

        /// <summary>
        /// Without a signed reading at 22:00 the energy of the two hours is not
        /// known by the hour - and is not worked out: all of it at the price of
        /// the night, the lower one, and a billing error that says so. Readings
        /// that were not signed change nothing.
        /// </summary>
        [Test]
        public void WithoutASignedReadingAtTheChange_TheLowerPrice_AndABillingError()
        {

            var settlement = WebPaymentSettlement.Settle(DayAndNight, TimeZoneInfo.Utc, start, start + TimeSpan.FromHours(2), [
                                 new ChargeSample(start + TimeSpan.FromHours(1), 11_000, null),
                                 new ChargeSample(start + TimeSpan.FromHours(2), 22_000, null)
                             ]);

            var error = settlement.BillingErrors.Single();

            Assert.Multiple(() => {
                Assert.That(settlement.Lines.Single().Element,   Is.EqualTo(0));
                Assert.That(settlement.Lines.Single().Quantity,  Is.EqualTo(22m));
                Assert.That(settlement.Gross,                    Is.EqualTo(6.60m));
                Assert.That(error.From,                          Is.EqualTo(start));
                Assert.That(error.To,                            Is.EqualTo(start + TimeSpan.FromHours(2)));
                Assert.That(error.Dimension,                     Is.EqualTo("ENERGY"));
                Assert.That(error.Quantity,                      Is.EqualTo(22m));
                Assert.That(error.Prices,                        Is.EqualTo(new[] { 0.30m, 0.50m }));
                Assert.That(error.Billed,                        Is.EqualTo(0.30m));
                Assert.That(settlement.ToJSON()["billingErrors"]!.Count(), Is.EqualTo(1));
            });

        }

        /// <summary>
        /// Where the time is priced by the clock, the clock is what measures
        /// it: no reading needed, and no billing error.
        /// </summary>
        [Test]
        public void TimeByTheClock_NeedsNoReading()
        {

            var tariff = Tariff(V.TaxIncluded.Yes, [
                             Element(new V.TariffRestrictions(StartTime: V.Time.FromHourMin(22, 0), EndTime: V.Time.FromHourMin(6, 0)),
                                     Price(TariffDimension.TIME, 1.00m)),
                             Element(null, Price(TariffDimension.TIME, 3.00m))
                         ]);

            var settlement = Evenly(tariff, TimeSpan.FromHours(2), 22_000);

            Assert.That(settlement.BillingErrors,  Is.Empty);
            Assert.That(settlement.Gross,          Is.EqualTo(4.00m));

        }

        #endregion

        #region TheClockIsTheLocationsClock()

        /// <summary>
        /// 20:30 to 21:30 UTC is 21:30 to 22:30 in Berlin in January: half of
        /// it at the price of the night that begins at 22:00 there.
        /// </summary>
        [Test]
        public void TheClockIsTheLocationsClock()
        {

            var berlin = TimeZoneInfo.FindSystemTimeZoneById("Europe/Berlin");

            var tariff = Tariff(V.TaxIncluded.Yes, [
                             Element(new V.TariffRestrictions(StartTime: V.Time.FromHourMin(22, 0), EndTime: V.Time.FromHourMin(6, 0)),
                                     Price(TariffDimension.ENERGY, 0.30m)),
                             Element(null, Price(TariffDimension.ENERGY, 0.50m))
                         ]);

            var from        = start - TimeSpan.FromMinutes(30);
            var settlement  = WebPaymentSettlement.Settle(tariff, berlin, from, from + TimeSpan.FromHours(1), [
                                                              new ChargeSample(start,                          5_000, null, Signed: true),
                                                              new ChargeSample(from + TimeSpan.FromHours(1), 10_000, null, Signed: true)
                                                          ]);

            Assert.That(settlement.Lines.Single(line => line.Element == 0).Quantity,  Is.EqualTo(5m));
            Assert.That(settlement.Lines.Single(line => line.Element == 1).Quantity,  Is.EqualTo(5m));
            Assert.That(settlement.Gross,                                             Is.EqualTo(4.00m));

        }

        #endregion

        #region TheFirstKilowattHoursCostMore()

        /// <summary>
        /// The first 10 kWh at 60 cents, the rest at 40.
        /// </summary>
        [Test]
        public void TheFirstKilowattHoursCostMore()
        {

            var tariff = Tariff(V.TaxIncluded.Yes, [
                             Element(new V.TariffRestrictions(MaxkWh: 10m), Price(TariffDimension.ENERGY, 0.60m)),
                             Element(null,                                    Price(TariffDimension.ENERGY, 0.40m))
                         ]);

            var settlement = Evenly(tariff, TimeSpan.FromHours(2), 20_000);

            Assert.That(settlement.Lines.Single(line => line.Element == 0).Quantity,  Is.EqualTo(10m));
            Assert.That(settlement.Lines.Single(line => line.Element == 1).Quantity,  Is.EqualTo(10m));
            Assert.That(settlement.Gross,                                             Is.EqualTo(10.00m));

        }

        #endregion

        #region TimeIsBilledInSteps()

        /// <summary>
        /// 20 minutes, in steps of a quarter of an hour: half an hour.
        /// </summary>
        [Test]
        public void TimeIsBilledInSteps()
        {

            var settlement = Evenly(Tariff(V.TaxIncluded.Yes, [ Element(null, Price(TariffDimension.TIME, 6.00m, StepSize: 900)) ]),
                                    TimeSpan.FromMinutes(20),
                                    2_000);

            var line = settlement.Lines.Single();

            Assert.That(line.Dimension,  Is.EqualTo("TIME"));
            Assert.That(line.Unit,       Is.EqualTo("h"));
            Assert.That(line.Quantity,   Is.EqualTo(0.5m));
            Assert.That(line.Used,       Is.EqualTo(0.3333m));
            Assert.That(line.Gross,      Is.EqualTo(3.00m));

        }

        #endregion

        #region EnergyIsBilledInSteps()

        /// <summary>
        /// 10.2 kWh, in steps of 1 kWh: 11 kWh.
        /// </summary>
        [Test]
        public void EnergyIsBilledInSteps()
        {

            var settlement = Evenly(Tariff(V.TaxIncluded.Yes, [ Element(null, Price(TariffDimension.ENERGY, 0.50m, StepSize: 1000)) ]),
                                    TimeSpan.FromHours(1),
                                    10_200);

            Assert.That(settlement.Lines.Single().Quantity,  Is.EqualTo(11m));
            Assert.That(settlement.Gross,                    Is.EqualTo(5.50m));

        }

        #endregion

        #region ParkingAfterAGracePeriod()

        /// <summary>
        /// An hour of charging, then an hour without: parking costs from 75
        /// minutes into the charge on - 45 minutes.
        /// </summary>
        [Test]
        public void ParkingAfterAGracePeriod()
        {

            var tariff = Tariff(V.TaxIncluded.Yes, [
                             Element(new V.TariffRestrictions(MinDuration: TimeSpan.FromMinutes(75)), Price(TariffDimension.PARKING_TIME, 6.00m)),
                             Element(null,                                                             Price(TariffDimension.ENERGY,       0.40m))
                         ]);

            var settlement = WebPaymentSettlement.Settle(tariff, TimeZoneInfo.Utc, start, start + TimeSpan.FromHours(2), [
                                 new ChargeSample(start,                         0,      true),
                                 new ChargeSample(start + TimeSpan.FromHours(1), 11_000, false)
                             ]);

            var parking = settlement.Lines.Single(line => line.Dimension == "PARKING_TIME");

            Assert.That(parking.Quantity,          Is.EqualTo(0.75m));
            Assert.That(parking.Gross,             Is.EqualTo(4.50m));
            Assert.That(settlement.Lines.Single(line => line.Dimension == "ENERGY").Gross, Is.EqualTo(4.40m));
            Assert.That(settlement.Gross,          Is.EqualTo(8.90m));
            Assert.That(settlement.ChargingTime,   Is.EqualTo(TimeSpan.FromHours(1)));
            Assert.That(settlement.ParkingTime,    Is.EqualTo(TimeSpan.FromHours(1)));

        }

        #endregion

        #region TimeCostsOnlyWhileCharging()

        [Test]
        public void TimeCostsOnlyWhileCharging()
        {

            var tariff = Tariff(V.TaxIncluded.Yes, [ Element(null, Price(TariffDimension.TIME, 3.00m)) ]);

            var settlement = WebPaymentSettlement.Settle(tariff, TimeZoneInfo.Utc, start, start + TimeSpan.FromHours(3), [
                                 new ChargeSample(start + TimeSpan.FromHours(1), 5_000, false),
                                 new ChargeSample(start + TimeSpan.FromHours(2), 5_000, true),
                                 new ChargeSample(start + TimeSpan.FromHours(3), 9_000, null)
                             ]);

            Assert.That(settlement.Lines.Single().Quantity,  Is.EqualTo(2m));
            Assert.That(settlement.Gross,                    Is.EqualTo(6.00m));

        }

        #endregion

        #region AFlatFeeOnce()

        [Test]
        public void AFlatFeeOnce()
        {

            var settlement = Evenly(Tariff(V.TaxIncluded.Yes, [ Element(null, Price(TariffDimension.FLAT,   1.00m),
                                                                               Price(TariffDimension.ENERGY, 0.50m)) ]),
                                    TimeSpan.FromHours(1),
                                    10_000);

            Assert.That(settlement.Lines.Select(line => line.Dimension),  Is.EqualTo(new[] { "FLAT", "ENERGY" }));
            Assert.That(settlement.Gross,                                  Is.EqualTo(6.00m));

        }

        #endregion

        #region TheLeastItCosts()

        [Test]
        public void TheLeastItCosts()
        {

            var settlement = Evenly(Tariff(V.TaxIncluded.No,
                                           [ Element(null, Price(TariffDimension.ENERGY, 0.50m)) ],
                                           MinPrice: new V.PriceLimit(2.00m, 2.38m)),
                                    TimeSpan.FromHours(1),
                                    1_000);

            var least = settlement.Lines.Single(line => line.Dimension == "MIN_PRICE");

            Assert.That(least.Net,          Is.EqualTo(1.50m));
            Assert.That(least.Gross,        Is.EqualTo(1.78m));
            Assert.That(settlement.Net,     Is.EqualTo(2.00m));
            Assert.That(settlement.Gross,   Is.EqualTo(2.38m));

        }

        #endregion

        #region TheMostItCosts()

        [Test]
        public void TheMostItCosts()
        {

            var settlement = Evenly(Tariff(V.TaxIncluded.Yes,
                                           [ Element(null, Price(TariffDimension.ENERGY, 1.00m)) ],
                                           MaxPrice: new V.PriceLimit(10.00m, 11.90m)),
                                    TimeSpan.FromHours(1),
                                    20_000);

            Assert.That(settlement.Lines.Single(line => line.Dimension == "MAX_PRICE").Gross,  Is.EqualTo(-8.10m));
            Assert.That(settlement.Gross,                                                     Is.EqualTo(11.90m));
            Assert.That(settlement.Net,                                                       Is.EqualTo(10.00m));

        }

        #endregion

        #region WhatDependsOnTheCurrentIsNeverApplied()

        [Test]
        public void WhatDependsOnTheCurrentIsNeverApplied()
        {

            var tariff = Tariff(V.TaxIncluded.Yes, [
                             Element(new V.TariffRestrictions(MinCurrent: 100m), Price(TariffDimension.ENERGY, 0.79m)),
                             Element(null,                                        Price(TariffDimension.ENERGY, 0.49m))
                         ]);

            Assert.That(Evenly(tariff, TimeSpan.FromHours(1), 10_000).Gross, Is.EqualTo(4.90m));

        }

        #endregion

        #region PowerIsTheMeanPower()

        /// <summary>
        /// A faster charge costs more: from 50 kW on, 69 cents.
        /// </summary>
        [Test]
        public void PowerIsTheMeanPower()
        {

            var tariff = Tariff(V.TaxIncluded.Yes, [
                             Element(new V.TariffRestrictions(MinPower: 50m), Price(TariffDimension.ENERGY, 0.69m)),
                             Element(null,                                     Price(TariffDimension.ENERGY, 0.49m))
                         ]);

            // 60 kWh in the first hour, 10 kWh in the second, signed.
            var settlement = WebPaymentSettlement.Settle(tariff, TimeZoneInfo.Utc, start, start + TimeSpan.FromHours(2), [
                                 new ChargeSample(start + TimeSpan.FromHours(1), 60_000, null, Signed: true),
                                 new ChargeSample(start + TimeSpan.FromHours(2), 70_000, null, Signed: true)
                             ]);

            Assert.That(settlement.Lines.Single(line => line.Element == 0).Quantity,  Is.EqualTo(60m));
            Assert.That(settlement.Lines.Single(line => line.Element == 1).Quantity,  Is.EqualTo(10m));

            // Not signed: what is known is the mean of the two hours, 35 kW.
            var unsigned   = WebPaymentSettlement.Settle(tariff, TimeZoneInfo.Utc, start, start + TimeSpan.FromHours(2), [
                                 new ChargeSample(start + TimeSpan.FromHours(1), 60_000, null),
                                 new ChargeSample(start + TimeSpan.FromHours(2), 70_000, null)
                             ]);

            Assert.That(unsigned.Lines.Single().Element,  Is.EqualTo(1));
            Assert.That(unsigned.Lines.Single().Quantity, Is.EqualTo(70m));

        }

        #endregion

        #region AMeterThatCountsBackGivesNothingBack()

        [Test]
        public void AMeterThatCountsBackGivesNothingBack()
        {

            var tariff = Tariff(V.TaxIncluded.Yes, [ Element(null, Price(TariffDimension.ENERGY, 0.50m)) ]);

            var settlement = WebPaymentSettlement.Settle(tariff, TimeZoneInfo.Utc, start, start + TimeSpan.FromHours(2), [
                                 new ChargeSample(start + TimeSpan.FromHours(1), 10_000, null),
                                 new ChargeSample(start + TimeSpan.FromHours(2),  4_000, null)
                             ]);

            Assert.That(settlement.EnergyWh,  Is.EqualTo(10_000m));
            Assert.That(settlement.Gross,     Is.EqualTo(5.00m));

        }

        #endregion

        #region NothingChargedCostsNothing()

        [Test]
        public void NothingChargedCostsNothing()
        {

            var settlement = WebPaymentSettlement.Settle(Tariff(V.TaxIncluded.Yes, [ Element(null, Price(TariffDimension.ENERGY, 0.50m)) ]),
                                                         TimeZoneInfo.Utc, start, start, []);

            Assert.That(settlement.Lines,  Is.Empty);
            Assert.That(settlement.Gross,  Is.EqualTo(0m));

        }

        #endregion


        #region ASessionIsSettledByTheTariffItKept()

        /// <summary>
        /// The OCPI tariff as a session keeps it, through the file and back.
        /// </summary>
        [Test]
        public void ASessionIsSettledByTheTariffItKept()
        {

            var tariff   = Tariff(V.TaxIncluded.Yes, [
                               Element(new V.TariffRestrictions(StartTime: V.Time.FromHourMin(22, 0), EndTime: V.Time.FromHourMin(6, 0)),
                                       Price(TariffDimension.ENERGY, 0.30m)),
                               Element(null, Price(TariffDimension.ENERGY, 0.50m), Price(TariffDimension.PARKING_TIME, 6m, StepSize: 60))
                           ]);

            var session  = new WebPaymentSession("abc", "PAY1", "station1", 1, start, start + TimeSpan.FromDays(1)) {
                               State       = WebPaymentState.Charging,
                               TariffOCPI  = tariff.ToJSON(),
                               TimeZone    = "Europe/Berlin",
                               Started     = start
                           };

            session.AddSample(new ChargeSample(start + TimeSpan.FromHours(1), 11_000, true));
            session.AddSample(new ChargeSample(start + TimeSpan.FromHours(2), 22_000, false));

            var before   = session.Settle(start + TimeSpan.FromHours(3))!;

            // As the store reads its file.
            using var reader = new JsonTextReader(new StringReader(session.ToJSON().ToString())) {
                                   DateParseHandling   = DateParseHandling.None,
                                   FloatParseHandling  = FloatParseHandling.Decimal
                               };

            Assert.That(WebPaymentSession.TryParse(JObject.Load(reader), out var again), Is.True);
            Assert.That(again!.Samples,  Has.Count.EqualTo(2));

            var after    = again.Settle(start + TimeSpan.FromHours(3))!;

            Assert.That(after.ToJSON().ToString(), Is.EqualTo(before.ToJSON().ToString()));

            // 21:00 to 22:00 UTC is the day in Berlin; then the night. And an
            // hour of parking at the day's price - 22:00 is 23:00 there.
            Assert.That(after.Gross, Is.GreaterThan(0m));

        }

        #endregion

        #region ManyReadingsAreThinnedOut()

        [Test]
        public void ManyReadingsAreThinnedOut()
        {

            var session = new WebPaymentSession("abc", "PAY1", "station1", 1, start, start + TimeSpan.FromDays(1));

            for (var i = 0; i < WebPaymentSession.MaxSamples * 3; i++)
                session.AddSample(new ChargeSample(start + TimeSpan.FromSeconds(i), i, null));

            Assert.That(session.Samples.Count,              Is.LessThanOrEqualTo(WebPaymentSession.MaxSamples));
            Assert.That(session.Samples[^1].EnergyWh,       Is.EqualTo(WebPaymentSession.MaxSamples * 3 - 1));
            Assert.That(session.Samples[0].EnergyWh,        Is.EqualTo(0m));

        }

        #endregion

        #region TheReadingsOfASignedDocument_AreWhereTheEnergyIsCut()

        /// <summary>
        /// The readings of an OCMF document that verified are the signed
        /// readings of a settlement - from its first, in Wh; a document that
        /// does not verify has none.
        /// </summary>
        [Test]
        public void TheReadingsOfASignedDocument_AreWhereTheEnergyIsCut()
        {

            var (document, publicKey) = SignedOCMF.Of(("2026-01-14T21:00:00", "B", 100m),
                                                      ("2026-01-14T22:00:01", "T", 111m),
                                                      ("2026-01-14T23:00:00", "E", 122m));

            var readings = CSMS.SignedReadingsOf(document, Convert.ToHexString(publicKey));

            Assert.That(readings.Select(reading => (reading.At, reading.EnergyWh, reading.Signed)),
                        Is.EqualTo(new[] {
                            (start,                                                   0m,      true),
                            (start + TimeSpan.FromHours(1) + TimeSpan.FromSeconds(1), 11_000m, true),
                            (start + TimeSpan.FromHours(2),                           22_000m, true)
                        }));

            var settlement = WebPaymentSettlement.Settle(DayAndNight, TimeZoneInfo.Utc, start, start + TimeSpan.FromHours(2), readings);

            Assert.That(settlement.BillingErrors,  Is.Empty);
            Assert.That(settlement.Gross,          Is.EqualTo(8.80m));

            Assert.That(CSMS.SignedReadingsOf(document.Replace("\"RV\":111", "\"RV\":112"), Convert.ToHexString(publicKey)), Is.Empty,
                        "the readings of a document that does not verify");

        }

        #endregion

        #region APhaseTwoSessionHasNoSettlement()

        [Test]
        public void APhaseTwoSessionHasNoSettlement()
        {

            var session = new WebPaymentSession("abc", "PAY1", "station1", 1, start, start + TimeSpan.FromDays(1)) {
                              Started = start
                          };

            Assert.That(session.Settle(start + TimeSpan.FromHours(1)), Is.Null);

        }

        #endregion

    }

}
