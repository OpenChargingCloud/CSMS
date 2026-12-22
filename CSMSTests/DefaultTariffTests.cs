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

using cloud.charging.open.CSMS.WebPayments;

using V = cloud.charging.open.protocols.OCPIv2_3_0;

#endregion

namespace cloud.charging.open.CSMS.Tests
{

    #region DefaultTariffTests

    /// <summary>
    /// An ad hoc tariff of OCPI 2.3.0 as the tariff of OCPP 2.1 a station is
    /// given with SetDefaultTariff.
    /// </summary>
    [TestFixture]
    public class DefaultTariffTests
    {

        #region (private static) Tariff(...) / Element(...) / Price(...)

        private static V.Tariff Tariff(V.TaxIncluded                TaxIncluded,
                                       IEnumerable<V.TariffElement>  Elements,
                                       V.PriceLimit?                 MinPrice     = null,
                                       V.PriceLimit?                 MaxPrice     = null,
                                       DateTimeOffset?               LastUpdated  = null)

            => new (CountryCode.Parse("DE"),
                    Party_Id.Parse("GEF"),
                    Tariff_Id.Parse("ADHOC"),
                    Currency.EUR,
                    Elements,
                    TaxIncluded,
                    TariffType.AD_HOC_PAYMENT,
                    MinPrice:     MinPrice,
                    MaxPrice:     MaxPrice,
                    LastUpdated:  LastUpdated ?? DateTimeOffset.Parse("2026-12-01T00:00:00Z"));

        private static V.TariffElement Element(V.TariffRestrictions?      Restrictions,
                                               params V.PriceComponent[]  Prices)

            => new (Prices, Restrictions);

        private static V.PriceComponent Price(TariffDimension  Dimension,
                                              Decimal          Amount,
                                              Decimal?         VAT       = 19m,
                                              UInt32           StepSize  = 1)

            => new (Dimension, Amount, VAT, StepSize);

        #endregion


        #region AnEnergyPriceWithVATIsGivenNet_WithItsVAT()

        /// <summary>
        /// OCPP 2.1 prices without taxes: 49 cents with 19% VAT included are
        /// 41.1765 cents and a tax rate of 19%, which the station adds again.
        /// </summary>
        [Test]
        public void AnEnergyPriceWithVATIsGivenNet_WithItsVAT()
        {

            var tariff = DefaultTariff.ToOCPP(Tariff(V.TaxIncluded.Yes, [ Element(null, Price(TariffDimension.ENERGY, 0.49m)) ]));

            Assert.That(tariff.Id.ToString(),        Does.Match("^ADHOC@[0-9a-f]{12}$"));
            Assert.That(tariff.Currency,             Is.EqualTo(Currency.EUR));

            var price = tariff.Energy!.Prices.Single();

            Assert.That(price.PriceKWh,              Is.EqualTo(0.411765m));
            Assert.That(price.StepSize,              Is.Null);
            Assert.That(price.Conditions,            Is.Null);
            Assert.That(Math.Round(price.PriceKWh * 1.19m, 2), Is.EqualTo(0.49m), "the station comes back to the price of OCPI");

            var taxRate = tariff.Energy.TaxRates.Single();

            Assert.That(taxRate.Type.ToString(),     Is.EqualTo("VAT"));
            Assert.That(taxRate.Tax.Value,           Is.EqualTo(19m));

            Assert.That(tariff.ChargingTime,         Is.Null);
            Assert.That(tariff.IdleTime,             Is.Null);
            Assert.That(tariff.FixedFee,             Is.Null);

        }

        #endregion

        #region TimeIsPricedPerMinute_ParkingIsIdleTime_FlatIsTheFixedFee()

        /// <summary>
        /// OCPI prices time per hour, OCPP 2.1 per minute; parking is idle
        /// time, a flat price the fixed fee. Without taxes included, the prices
        /// stand as they are, with their VAT beside them.
        /// </summary>
        [Test]
        public void TimeIsPricedPerMinute_ParkingIsIdleTime_FlatIsTheFixedFee()
        {

            var tariff = DefaultTariff.ToOCPP(Tariff(V.TaxIncluded.No, [
                                                         Element(null,
                                                                 Price(TariffDimension.ENERGY,       0.40m, StepSize: 100),
                                                                 Price(TariffDimension.TIME,         3.00m, StepSize: 60),
                                                                 Price(TariffDimension.FLAT,         1.00m)),
                                                         Element(new V.TariffRestrictions(MinDuration: TimeSpan.FromMinutes(240)),
                                                                 Price(TariffDimension.PARKING_TIME, 6.00m))
                                                     ]));

            Assert.That(tariff.Energy!.      Prices.Single().PriceKWh,    Is.EqualTo(0.40m));
            Assert.That(tariff.Energy.       Prices.Single().StepSize?.Value, Is.EqualTo(100m), "OCPI's step size of energy is in Wh");
            Assert.That(tariff.ChargingTime!.Prices.Single().PriceMinute, Is.EqualTo(0.05m));
            Assert.That(tariff.ChargingTime. Prices.Single().StepSize,    Is.EqualTo(TimeSpan.FromMinutes(1)), "OCPI's step size of time is in seconds");
            Assert.That(tariff.FixedFee!.    Prices.Single().PriceFixed,  Is.EqualTo(1.00m));

            var idle = tariff.IdleTime!.Prices.Single();

            Assert.That(idle.PriceMinute,                 Is.EqualTo(0.10m));
            Assert.That(idle.Conditions?.MinTime,         Is.EqualTo(TimeSpan.FromMinutes(240)));

            Assert.That(tariff.ChargingTime.TaxRates.Single().Tax.Value, Is.EqualTo(19m));

        }

        #endregion

        #region TheRestrictionsOfAnElementAreTheConditionsOfItsPrices()

        /// <summary>
        /// One dimension, one list, in the order of the elements: the first
        /// price whose conditions hold is the price, as in OCPI.
        /// </summary>
        [Test]
        public void TheRestrictionsOfAnElementAreTheConditionsOfItsPrices()
        {

            var tariff = DefaultTariff.ToOCPP(Tariff(V.TaxIncluded.Yes, [
                                                         Element(new V.TariffRestrictions(StartTime:  V.Time.FromHourMin(22, 0),
                                                                                          EndTime:    V.Time.FromHourMin( 6, 0),
                                                                                          DayOfWeek:  [ DayOfWeek.Saturday, DayOfWeek.Sunday ]),
                                                                 Price(TariffDimension.ENERGY, 0.39m)),
                                                         Element(new V.TariffRestrictions(MaxkWh: 10m, MinPower: 50m),
                                                                 Price(TariffDimension.ENERGY, 0.69m)),
                                                         Element(null,
                                                                 Price(TariffDimension.ENERGY, 0.49m))
                                                     ]));

            var prices = tariff.Energy!.Prices.ToArray();

            Assert.That(prices, Has.Length.EqualTo(3));

            Assert.That(prices[0].Conditions?.StartTimeOfDay,  Is.EqualTo(new TimeOnly(22, 0)));
            Assert.That(prices[0].Conditions?.EndTimeOfDay,    Is.EqualTo(new TimeOnly( 6, 0)));
            Assert.That(prices[0].Conditions?.DaysOfWeek,      Is.EquivalentTo(new[] { DayOfWeek.Saturday, DayOfWeek.Sunday }));

            Assert.That(prices[1].Conditions?.MaxEnergy?.kWh,  Is.EqualTo(10m));
            Assert.That(prices[1].Conditions?.MinPower?.kW,    Is.EqualTo(50m));

            Assert.That(prices[2].Conditions,                  Is.Null);

        }

        #endregion

        #region AReservationIsLeftOut_NoTaxesAreNoTaxRate_LimitsAreCosts()

        /// <summary>
        /// An ad hoc charge reserves nothing; where no taxes apply there is no
        /// tax rate; the least and the most a charge costs are its costs.
        /// </summary>
        [Test]
        public void AReservationIsLeftOut_NoTaxesAreNoTaxRate_LimitsAreCosts()
        {

            var tariff = DefaultTariff.ToOCPP(Tariff(V.TaxIncluded.NA, [
                                                         Element(new V.TariffRestrictions(Reservation: ReservationRestrictions.RESERVATION),
                                                                 Price(TariffDimension.TIME, 9.00m)),
                                                         Element(null,
                                                                 Price(TariffDimension.ENERGY, 0.49m))
                                                     ],
                                                     MinPrice: new V.PriceLimit(1.00m, 1.19m),
                                                     MaxPrice: new V.PriceLimit(50.00m, null)));

            Assert.That(tariff.ChargingTime,                     Is.Null, "the price of a reservation");
            Assert.That(tariff.Energy!.Prices.Single().PriceKWh, Is.EqualTo(0.49m));
            Assert.That(tariff.Energy.TaxRates,                  Is.Empty);

            Assert.That(tariff.MinCost?.ExcludingTaxes,          Is.EqualTo(1.00m));
            Assert.That(tariff.MinCost?.IncludingTaxes,          Is.EqualTo(1.19m));
            Assert.That(tariff.MaxCost?.ExcludingTaxes,          Is.EqualTo(50.00m));

        }

        #endregion

        #region AChangedTariffIsAnotherTariff()

        /// <summary>
        /// A station may refuse a tariff whose id it holds with other prices:
        /// a change of the tariff of OCPI is given under another id.
        /// </summary>
        [Test]
        public void AChangedTariffIsAnotherTariff()
        {

            var before = Tariff(V.TaxIncluded.Yes, [ Element(null, Price(TariffDimension.ENERGY, 0.49m)) ]);
            var after  = Tariff(V.TaxIncluded.Yes, [ Element(null, Price(TariffDimension.ENERGY, 0.59m)) ], LastUpdated: DateTimeOffset.Parse("2026-12-02T00:00:00Z"));

            Assert.That(DefaultTariff.IdOf(after), Is.Not.EqualTo(DefaultTariff.IdOf(before)));
            Assert.That(DefaultTariff.IdOf(after), Does.StartWith("ADHOC@"));

        }

        /// <summary>
        /// OCPI takes a change a few milliseconds later: it is another tariff
        /// all the same, and not one the station holds already.
        /// </summary>
        [Test]
        public void TwoChangesWithinASecond_AreTwoTariffs()
        {

            var at     = DateTimeOffset.Parse("2026-12-02T10:43:52.100Z");
            var before = Tariff(V.TaxIncluded.Yes, [ Element(null, Price(TariffDimension.ENERGY, 0.49m)) ], LastUpdated: at);
            var after  = Tariff(V.TaxIncluded.Yes, [ Element(null, Price(TariffDimension.ENERGY, 0.59m)) ], LastUpdated: at.AddMilliseconds(300));

            Assert.That(DefaultTariff.IdOf(after), Is.Not.EqualTo(DefaultTariff.IdOf(before)));

        }

        /// <summary>
        /// The same prices updated again are the same tariff: the station
        /// holds it already, and need not be given it again.
        /// </summary>
        [Test]
        public void TheSamePricesUpdatedAgain_AreTheSameTariff()
        {

            var before = Tariff(V.TaxIncluded.Yes, [ Element(null, Price(TariffDimension.ENERGY, 0.49m)) ]);
            var after  = Tariff(V.TaxIncluded.Yes, [ Element(null, Price(TariffDimension.ENERGY, 0.49m)) ], LastUpdated: DateTimeOffset.Parse("2026-12-02T00:00:00Z"));

            Assert.That(DefaultTariff.IdOf(after),               Is.EqualTo(DefaultTariff.IdOf(before)));
            Assert.That(DefaultTariff.ToOCPP(after).Id.ToString(), Is.EqualTo(DefaultTariff.IdOf(after)));

        }

        #endregion

    }

    #endregion

    #region DefaultTariffOverOCPPTests

    /// <summary>
    /// The EVSEs of a station of OCPP 2.1 that sells through the payment page
    /// are given its tariff with SetDefaultTariff: the display shows the price
    /// the phone shows.
    /// </summary>
    [TestFixture]
    public class DefaultTariffOverOCPPTests : AWebPaymentChargingTests
    {

        #region (private) Given(Count)

        /// <summary>
        /// The SetDefaultTariffs the station got, once there are as many.
        /// </summary>
        private async Task<JObject[]> Given(Int32 Count)
        {

            await StationsAtLocations.Until(() => CallsOf("SetDefaultTariff").Length >= Count,
                                            $"the station was never given {Count} tariff(s): {String.Join(", ", Calls.Select(call => call[2]))}");

            return CallsOf("SetDefaultTariff");

        }

        #endregion

        #region (private) Booted()

        private async Task Booted()
        {

            var answer = await AskTheCSMS(new JArray(2, Guid.NewGuid().ToString(), "BootNotification", new JObject(
                                              new JProperty("chargingStation", new JObject(new JProperty("model", "Test"), new JProperty("vendorName", "OpenChargingCloud"))),
                                              new JProperty("reason",          "PowerUp")
                                          )));

            Assert.That(answer[2]?["status"]?.Value<String>(), Is.EqualTo("Accepted"), answer.ToString());

        }

        #endregion


        #region AnEVSEIsGivenItsTariff_Once()

        /// <summary>
        /// The EVSE at the location is given its ad hoc tariff, net with its
        /// VAT, as soon as there is one - and not again with every
        /// StatusNotification.
        /// </summary>
        [Test]
        public async Task AnEVSEIsGivenItsTariff_Once()
        {

            TheStationGoesAlong();
            await AtTheLocation();
            await WithAPrice();

            var given  = (await Given(1)).Single();
            var tariff = given["tariff"]!;

            Assert.That(given.Value<Int32>("evseId"),                                      Is.EqualTo(1));
            Assert.That(tariff.Value<String>("tariffId"),                                  Does.StartWith(TariffId + "@"));
            Assert.That(tariff.Value<String>("currency"),                                  Is.EqualTo("EUR"));
            Assert.That(tariff["energy"]?["prices"]?[0]?.Value<Decimal>("priceKwh"),       Is.EqualTo(0.411765m).Within(0.0000001m));
            Assert.That(tariff["energy"]?["taxRates"]?[0]?.Value<String>("type"),         Is.EqualTo("VAT"));
            Assert.That(tariff["energy"]?["taxRates"]?[0]?.Value<Decimal>("tax"),         Is.EqualTo(19m));

            // Given, it is not given again.
            Assert.That(await CSMS.GiveDefaultTariff(NetworkingNode_Id.Parse("cs001"), 1), Is.True);
            await StatusNotification(1, "Occupied");
            await StatusNotification(1, "Available");
            Assert.That(await CSMS.GiveDefaultTariff(NetworkingNode_Id.Parse("cs001"), 1), Is.True);

            Assert.That(CallsOf("SetDefaultTariff"), Has.Length.EqualTo(1));

        }

        #endregion

        #region ManyWhoAskAtOnce_GiveTheTariffOnce()

        /// <summary>
        /// A StatusNotification and a tariff of OCPI at the same moment: the
        /// EVSE is given its tariff once, not by each who asked.
        /// </summary>
        [Test]
        public async Task ManyWhoAskAtOnce_GiveTheTariffOnce()
        {

            TheStationGoesAlong();
            await AtTheLocation();
            await WithAPrice();
            await Given(1);

            // A changed tariff, to be given again: by the CSMS itself, now that
            // OCPI told it, and by each of the 32 below - all at once.
            var changed = await StationsAtLocations.Of(CSMS).CommonAPI.AddOrUpdateTariff(
                                    new V.Tariff(
                                        CSMS.PartyId.CountryCode,
                                        CSMS.PartyId.PartyId,
                                        Tariff_Id.Parse(TariffId),
                                        Currency.EUR,
                                        [ new V.TariffElement(new V.PriceComponent(TariffDimension.ENERGY, 0.59m, 19m)) ],
                                        V.TaxIncluded.Yes,
                                        TariffType.AD_HOC_PAYMENT,
                                        LastUpdated: DateTimeOffset.UtcNow.AddMinutes(1)
                                    )
                                );

            Assert.That(changed.IsSuccess, Is.True, changed.ErrorResponse);

            var go      = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var askers  = Enumerable.Range(0, 32).
                                     Select(_ => Task.Run(async () => {
                                                     await go.Task;
                                                     return await CSMS.GiveDefaultTariff(NetworkingNode_Id.Parse("cs001"), 1);
                                                 })).
                                     ToArray();

            go.SetResult();

            Assert.That(await Task.WhenAll(askers), Is.All.True);

            // The 32 are done, their tariffs given; the CSMS's own may still
            // be on its way - but none after it.
            var given = await Given(2);

            Assert.That(given,                                         Has.Length.EqualTo(2));
            Assert.That(given[1]["tariff"]?.Value<String>("tariffId"), Is.Not.EqualTo(given[0]["tariff"]?.Value<String>("tariffId")));

        }

        #endregion

        #region AStationThatRegisters_IsGivenItAgain()

        /// <summary>
        /// A station that registers may have forgotten what it was given: the
        /// next StatusNotification of the EVSE gives it again.
        /// </summary>
        [Test]
        public async Task AStationThatRegisters_IsGivenItAgain()
        {

            TheStationGoesAlong();
            await AtTheLocation();
            await WithAPrice();
            await Given(1);

            await Booted();
            await StatusNotification(1, "Available");

            var given = await Given(2);

            Assert.That(given[1]["tariff"]?.Value<String>("tariffId"), Is.EqualTo(given[0]["tariff"]?.Value<String>("tariffId")));

        }

        #endregion

        #region AChangedTariff_IsGivenAgain_UnderAnotherId()

        /// <summary>
        /// The tariff of OCPI changes: the EVSE is given the new one at once,
        /// under another id.
        /// </summary>
        [Test]
        public async Task AChangedTariff_IsGivenAgain_UnderAnotherId()
        {

            TheStationGoesAlong();
            await AtTheLocation();
            await WithAPrice();
            await Given(1);

            var changed = await StationsAtLocations.Of(CSMS).CommonAPI.AddOrUpdateTariff(
                                    new V.Tariff(
                                        CSMS.PartyId.CountryCode,
                                        CSMS.PartyId.PartyId,
                                        Tariff_Id.Parse(TariffId),
                                        Currency.EUR,
                                        [ new V.TariffElement(new V.PriceComponent(TariffDimension.ENERGY, 0.59m, 19m)) ],
                                        V.TaxIncluded.Yes,
                                        TariffType.AD_HOC_PAYMENT,
                                        LastUpdated: DateTimeOffset.UtcNow.AddMinutes(1)
                                    )
                                );

            Assert.That(changed.IsSuccess, Is.True, changed.ErrorResponse);

            var given = await Given(2);

            // Should it fail once more, all that was given, and to which EVSE.
            var all   = String.Join(", ", given.Select(call => $"EVSE {call.Value<Int32>("evseId")}: {call["tariff"]?.Value<String>("tariffId")}"));

            Assert.That(given[1]["tariff"]?.Value<String>("tariffId"),                      Is.Not.EqualTo(given[0]["tariff"]?.Value<String>("tariffId")), all);
            Assert.That(given[1]["tariff"]?["energy"]?["prices"]?[0]?.Value<Decimal>("priceKwh"), Is.EqualTo(Math.Round(0.59m / 1.19m, 6)).Within(0.0000001m));

        }

        #endregion

        #region ATariffNotTaken_IsLoggedWithTheStationsOwnWords()

        /// <summary>
        /// A station that does not take the tariff says why: its reason code
        /// and its own words (AdditionalInfo) are both in the log, as with a
        /// tariff refused for a transaction.
        /// </summary>
        [Test]
        public async Task ATariffNotTaken_IsLoggedWithTheStationsOwnWords()
        {

            var said = new System.Collections.Concurrent.ConcurrentQueue<String>();
            void Heard(cloud.charging.open.protocols.WWCP.Node.Logging.LogEntry Entry) => said.Enqueue(Entry.Message);

            TheStationGoesAlong();

            var goesAlong = OnCall;
            OnCall = (action, payload, n) => action == "SetDefaultTariff"
                                                 ? [ new JArray(3, "{id}", new JObject(
                                                         new JProperty("status",      "Rejected"),
                                                         new JProperty("statusInfo",  new JObject(
                                                             new JProperty("reasonCode",      "NoDisplay"),
                                                             new JProperty("additionalInfo",  "EVSE 1 has no display for prices")
                                                         ))
                                                     )) ]
                                                 : goesAlong!(action, payload, n);

            CSMS.Log.OnLogged += Heard;

            try
            {

                await AtTheLocation();
                await WithAPrice();
                await Given(1);

                await StationsAtLocations.Until(() => said.Any(line => line.Contains("did not take the tariff")),
                                                "the CSMS never logged the tariff not taken");

                Assert.That(said.First(line => line.Contains("did not take the tariff")),
                            Does.Match(@": Rejected: NoDisplay\. EVSE 1 has no display for prices\. The payment page shows the price all the same\.$"));

            }
            finally
            {
                CSMS.Log.OnLogged -= Heard;
            }

        }

        #endregion

    }

    #endregion

}
