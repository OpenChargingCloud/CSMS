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

using org.GraphDefined.Vanaheimr.Hermod.HTTP;

using cloud.charging.open.protocols.OCPI;
using cloud.charging.open.protocols.WWCP.NetworkingNode;
using cloud.charging.open.protocols.WWCP.Node.TestKit;

using cloud.charging.open.CSMS.OCPI;

using V        = cloud.charging.open.protocols.OCPIv2_3_0;
using OCPPv2_1 = cloud.charging.open.protocols.OCPPv2_1;

#endregion

namespace cloud.charging.open.CSMS.Tests
{

    #region StationsAtLocations

    /// <summary>
    /// What both fixtures below publish and look for: a location of OCPI 2.3.0
    /// with charging stations at it, and the EVSEs it has.
    /// </summary>
    internal static class StationsAtLocations
    {

        /// <summary>
        /// A CSMS that speaks OCPI 2.3.0 beside 2.2.1.
        /// </summary>
        public static JObject With230(JObject Configuration)
        {

            var configuration = (JObject) Configuration.DeepClone();

            if (configuration["ocpi"] is not JObject ocpi)
                configuration["ocpi"] = ocpi = new JObject();

            ocpi["versions"] = new JArray("2.2.1", "2.3.0");

            return configuration;

        }

        /// <summary>
        /// A location as the locations page sends it.
        /// </summary>
        public static JObject ALocation(String           Version,
                                        String           Id,
                                        params String[]  Stations)

            => new (
                   new JProperty("version",     Version),
                   new JProperty("id",          Id),
                   new JProperty("name",        "Am Markt"),
                   new JProperty("address",     "Markt 1"),
                   new JProperty("city",        "Jena"),
                   new JProperty("postalCode",  "07743"),
                   new JProperty("country",     "DEU"),
                   new JProperty("latitude",    50.927054),
                   new JProperty("longitude",   11.5892372),
                   new JProperty("timeZone",    "Europe/Berlin"),
                   new JProperty("stations",    new JArray(Stations))
               );

        /// <summary>
        /// The version 2.3.0 of a CSMS.
        /// </summary>
        public static OCPIv2_3_0 Of(CSMS CSMS)

            => CSMS.OCPIVersions.OfType<OCPIv2_3_0>().Single();

        /// <summary>
        /// A location of 2.3.0, as the locations page reads it, or null.
        /// </summary>
        public static JObject? Location(CSMS    CSMS,
                                        String  Id)

            => Of(CSMS).Locations.FirstOrDefault(location => location.Value<String>("id") == Id);

        /// <summary>
        /// An EVSE of a location of 2.3.0, as OCPI writes it, or null.
        /// </summary>
        public static JObject? EVSE(CSMS    CSMS,
                                    String  LocationId,
                                    String  UId)

            => (Location(CSMS, LocationId)?["evses"] as JArray)?.
                   OfType<JObject>().
                   FirstOrDefault(evse => evse.Value<String>("uid") == UId);

        /// <summary>
        /// Wait for something, a second at a time, ten seconds at most.
        /// </summary>
        public static async Task Until(Func<Boolean>  Condition,
                                       String         What)
        {

            for (var i = 0; i < 100 && !Condition(); i++)
                await Task.Delay(100);

            Assert.That(Condition(), Is.True, What);

        }

    }

    #endregion


    /// <summary>
    /// The charging stations that stand at a location of OCPI 2.3.0: named when
    /// it is published, kept between starts, and the EVSEs of the location
    /// made and changed as the stations say they stand.
    /// </summary>
    [TestFixture]
    public class StationsAtLocationsTests : ACSMSTests
    {

        #region (override) Configuration

        protected override JObject Configuration
            => StationsAtLocations.With230(TestCSMSs.Offline);

        #endregion


        #region TheStationsOfALocationAreKept()

        /// <summary>
        /// The stations a location is published with are the location's: on the
        /// page, and after a restart - and nothing a partner is sent.
        /// </summary>
        [Test]
        public async Task TheStationsOfALocationAreKept()
        {

            var added = await CSMS.AddLocationAsync(StationsAtLocations.ALocation("2.3.0", "LOC1", "CS001", " CS002 ", "CS001"));

            Assert.That(added.Success, Is.True, added.Message);

            Assert.Multiple(() => {

                Assert.That(added.Data?["stations"]?.Values<String>(),                                       Is.EqualTo(new[] { "CS001", "CS002" }), "Trimmed, and each one once.");
                Assert.That(StationsAtLocations.Location(CSMS, "LOC1")?["stations"]?.Values<String>(),      Is.EqualTo(new[] { "CS001", "CS002" }));
                Assert.That(CSMS.LocationsJSON()["locations"]?.First?["stations"]?.Values<String>(),        Is.EqualTo(new[] { "CS001", "CS002" }));

                // What the library keeps, and pushes, of the location.
                var pushed = StationsAtLocations.Of(CSMS).CommonAPI.GetLocations(CSMS.PartyId).Single().ToJSON().ToString();

                Assert.That(pushed, Does.Not.Contain("CS001"), "The names of the stations are in what a partner is sent.");

                Assert.That(File.Exists(Path.Combine(CSMS.OCPIDirectory, OCPIv2_3_0.StationsFileName)), Is.True);

            });

            await CSMS.Stop();

            // Made again, on fresh ports, in the same directory, as the
            // partners are in OCPITests.ThePartnersAreKeptBetweenStarts.
            var again = await TestPorts.StartedOnFreshPorts(() => TestCSMSs.New(Directory, Configuration, Clock));

            try
            {

                Assert.That(StationsAtLocations.Of(again).StationsAt(Location_Id.Parse("LOC1")).Select(station => station.ToString()),
                            Is.EqualTo(new[] { "CS001", "CS002" }),
                            "The stations at the location are gone after a restart.");

            }
            finally
            {
                await again.DisposeAsync();
            }

        }

        #endregion

        #region AWithdrawnLocationHasNoStations()

        /// <summary>
        /// A location that is withdrawn takes its stations with it: published
        /// again, it has the ones it is published with.
        /// </summary>
        [Test]
        public async Task AWithdrawnLocationHasNoStations()
        {

            Assert.That((await CSMS.AddLocationAsync(StationsAtLocations.ALocation("2.3.0", "LOC1", "CS001"))).Success, Is.True);
            Assert.That((await CSMS.RemoveLocationAsync("2.3.0", "LOC1")).Success, Is.True);

            Assert.That(StationsAtLocations.Of(CSMS).StationsAt(Location_Id.Parse("LOC1")), Is.Empty);
            Assert.That(StationsAtLocations.Of(CSMS).StationsAtLocations.LocationsOf(NetworkingNode_Id.Parse("CS001")), Is.Empty);

        }

        #endregion

        #region StationsAreRefusedWhereTheVersionKeepsNone()

        /// <summary>
        /// A location of 2.2.1 is a place on a map: stations named at one are
        /// refused, and say where they are kept - and none at all is fine.
        /// </summary>
        [Test]
        public async Task StationsAreRefusedWhereTheVersionKeepsNone()
        {

            var refused = await CSMS.AddLocationAsync(StationsAtLocations.ALocation("2.2.1", "LOC1", "CS001"));
            var none    = await CSMS.AddLocationAsync(StationsAtLocations.ALocation("2.2.1", "LOC2"));

            Assert.Multiple(() => {
                Assert.That(refused.Success, Is.False);
                Assert.That(refused.Message, Does.Contain("2.3.0"));
                Assert.That(none.   Success, Is.True, none.Message);
            });

        }

        #endregion

        #region StationsThatAreNoNamesAreRefused()

        /// <summary>
        /// "stations" is a list of names: anything else is refused, with what
        /// to write instead.
        /// </summary>
        [Test]
        public async Task StationsThatAreNoNamesAreRefused()
        {

            var notAList  = StationsAtLocations.ALocation("2.3.0", "LOC1");
            notAList["stations"] = "CS001";

            var aNumber   = StationsAtLocations.ALocation("2.3.0", "LOC2");
            aNumber["stations"] = new JArray(42);

            var empty     = StationsAtLocations.ALocation("2.3.0", "LOC3", "");

            var nothing   = StationsAtLocations.ALocation("2.3.0", "LOC4");
            nothing["stations"] = JValue.CreateNull();

            var refusedList    = await CSMS.AddLocationAsync(notAList);
            var refusedNumber  = await CSMS.AddLocationAsync(aNumber);
            var refusedEmpty   = await CSMS.AddLocationAsync(empty);
            var takenNull      = await CSMS.AddLocationAsync(nothing);

            Assert.Multiple(() => {
                Assert.That(refusedList.  Success,  Is.False);
                Assert.That(refusedList.  Message,  Does.Contain("'stations'"));
                Assert.That(refusedNumber.Success,  Is.False);
                Assert.That(refusedEmpty. Success,  Is.False);
                Assert.That(takenNull.    Success,  Is.True, takenNull.Message);
            });

        }

        #endregion

        #region TheStatusOfAConnectorInTheWordsOfOCPI(OCPP, OCPI)

        /// <summary>
        /// How a station says a connector stands, and how a partner is told it.
        /// </summary>
        [TestCase("Available",    "AVAILABLE")]
        [TestCase("Occupied",     "CHARGING")]
        [TestCase("Reserved",     "RESERVED")]
        [TestCase("Unavailable",  "INOPERATIVE")]
        [TestCase("Faulted",      "OUTOFORDER")]
        [TestCase("Unknown",      "UNKNOWN")]
        public void TheStatusOfAConnectorInTheWordsOfOCPI(String OCPP, String OCPI)
        {
            Assert.That(CSMS.OCPIStatusOf(OCPPv2_1.ConnectorStatus.Parse(OCPP)).ToString(), Is.EqualTo(OCPI));
        }

        #endregion

        #region WhatAnEMSPIsToldOfAnUnlock(OCPP, OCPI)

        /// <summary>
        /// What a station answers an UnlockConnector, and what the EMSP that
        /// asked for it is told.
        /// </summary>
        [TestCase(OCPPv2_1.UnlockStatus.Unlocked,                      V.CommandResultTypes.ACCEPTED)]
        [TestCase(OCPPv2_1.UnlockStatus.UnlockFailed,                  V.CommandResultTypes.FAILED)]
        [TestCase(OCPPv2_1.UnlockStatus.OngoingAuthorizedTransaction,  V.CommandResultTypes.REJECTED)]
        [TestCase(OCPPv2_1.UnlockStatus.UnknownConnector,              V.CommandResultTypes.REJECTED)]
        public void WhatAnEMSPIsToldOfAnUnlock(OCPPv2_1.UnlockStatus OCPP, V.CommandResultTypes OCPI)
        {
            Assert.That(OCPIv2_3_0.ResultOf(OCPP), Is.EqualTo(OCPI));
        }

        #endregion

        #region AnEVSEIsMadeAndChangedAsItsStationSays()

        /// <summary>
        /// The first word of a station makes its EVSE, with the connector it
        /// named; another connector is added to it; a new status changes it,
        /// and the same status again nothing - and a station at no location
        /// has no EVSE anywhere.
        /// </summary>
        [Test]
        public async Task AnEVSEIsMadeAndChangedAsItsStationSays()
        {

            Assert.That((await CSMS.AddLocationAsync(StationsAtLocations.ALocation("2.3.0", "LOC1", "CS001"))).Success, Is.True);

            var cs001 = NetworkingNode_Id.Parse("CS001");

            await CSMS.EVSEStatusChangedAsync(cs001,                             1, 1, StatusType.AVAILABLE);

            var made = StationsAtLocations.EVSE(CSMS, "LOC1", "CS001-1");

            Assert.Multiple(() => {
                Assert.That(made,                                                         Is.Not.Null, "The EVSE was not made.");
                Assert.That(made?.Value<String>("status"),                                Is.EqualTo("AVAILABLE"));
                Assert.That(made?.Value<String>("evse_id"),                               Is.EqualTo($"{CSMS.PartyId.CountryCode}*{CSMS.PartyId.PartyId}*ECS001*1"));
                Assert.That((made?["connectors"] as JArray)?.Count,                       Is.EqualTo(1));
                Assert.That(made?["connectors"]?[0]?.Value<String>("standard"),           Is.EqualTo("IEC_62196_T2"));
                Assert.That(made?["connectors"]?[0]?.Value<String>("power_type"),         Is.EqualTo("AC_3_PHASE"));
            });

            await CSMS.EVSEStatusChangedAsync(cs001,                             1, 2, StatusType.AVAILABLE);
            await CSMS.EVSEStatusChangedAsync(cs001,                             1, 1, StatusType.CHARGING);
            await CSMS.EVSEStatusChangedAsync(cs001,                             1, 1, StatusType.CHARGING);
            await CSMS.EVSEStatusChangedAsync(NetworkingNode_Id.Parse("CS999"),  1, 1, StatusType.CHARGING);

            var changed = StationsAtLocations.EVSE(CSMS, "LOC1", "CS001-1");

            Assert.Multiple(() => {

                Assert.That(changed?.Value<String>("status"),                             Is.EqualTo("CHARGING"));
                Assert.That((changed?["connectors"] as JArray)?.Select(connector => connector.Value<String>("id")),
                                                                                          Is.EquivalentTo(new[] { "1", "2" }));

                Assert.That(StationsAtLocations.Of(CSMS).Locations.SelectMany(location => location["evses"] as JArray ?? []).Count(),
                            Is.EqualTo(1),
                            "A station at no location has an EVSE.");

                var said = CSMS.Log.Recent(200).Select(entry => entry.Message).ToArray();

                Assert.That(said, Has.One.EqualTo("The EVSE 'CS001-1' at 'LOC1' is new, and AVAILABLE (OCPI 2.3.0)."));
                Assert.That(said, Has.One.EqualTo("The EVSE 'CS001-1' at 'LOC1' has the connector '2' now, and is AVAILABLE (OCPI 2.3.0)."));
                Assert.That(said, Has.One.EqualTo("The EVSE 'CS001-1' at 'LOC1' is CHARGING now (OCPI 2.3.0)."), "A status said again was said again in the log.");

            });

        }

        #endregion

        #region AStationWithAnOddNameHasNoEVSEId()

        /// <summary>
        /// A station whose name is more than letters and digits makes an EVSE
        /// with a uid, and without an EVSE ID of eMI3.
        /// </summary>
        [Test]
        public async Task AStationWithAnOddNameHasNoEVSEId()
        {

            Assert.That((await CSMS.AddLocationAsync(StationsAtLocations.ALocation("2.3.0", "LOC1", "cs-01"))).Success, Is.True);

            await CSMS.EVSEStatusChangedAsync(NetworkingNode_Id.Parse("cs-01"), 2, 1, StatusType.RESERVED);

            var made = StationsAtLocations.EVSE(CSMS, "LOC1", "cs-01-2");

            Assert.Multiple(() => {
                Assert.That(made,                              Is.Not.Null);
                Assert.That(made?.Value<String>("status"),     Is.EqualTo("RESERVED"));
                Assert.That(made?["evse_id"],                  Is.Null);
            });

        }

        #endregion

        #region AConnectorOfNoStationIsNotUnlocked()

        /// <summary>
        /// An EVSE or a connector this operator does not have is REJECTED,
        /// and nobody is asked.
        /// </summary>
        [Test]
        public async Task AConnectorOfNoStationIsNotUnlocked()
        {

            Assert.That((await CSMS.AddLocationAsync(StationsAtLocations.ALocation("2.3.0", "LOC1", "CS001"))).Success, Is.True);

            await CSMS.EVSEStatusChangedAsync(NetworkingNode_Id.Parse("CS001"), 1, 1, StatusType.AVAILABLE);

            var version   = StationsAtLocations.Of(CSMS);
            var emsp      = RemoteParty_Id.From(CountryCode.Parse("DE"), Party_Id.Parse("GDF"), Role.EMSP);

            var noEVSE    = await version.UnlockConnector(emsp, Unlock("LOC1", "CS001-9", "1"));
            var noPlace   = await version.UnlockConnector(emsp, Unlock("LOC9", "CS001-1", "1"));
            var noPlug    = await version.UnlockConnector(emsp, Unlock("LOC1", "CS001-1", "7"));

            Assert.Multiple(() => {

                Assert.That(noEVSE. Result, Is.EqualTo(V.CommandResultTypes.REJECTED));
                Assert.That(noPlace.Result, Is.EqualTo(V.CommandResultTypes.REJECTED));
                Assert.That(noPlug. Result, Is.EqualTo(V.CommandResultTypes.REJECTED));

                Assert.That(CSMS.Log.Recent(200).Select(entry => entry.Message),
                            Has.Some.EqualTo($"The roaming partner '{emsp}' asked to unlock the connector '1' of the EVSE 'CS001-9' at 'LOC1' (OCPI 2.3.0), and is told REJECTED: there is no EVSE 'CS001-9' at 'LOC1'."));

            });

        }

        #endregion


        #region (internal static) Unlock(LocationId, EVSEUId, ConnectorId)

        /// <summary>
        /// An UNLOCK_CONNECTOR, as an EMSP sends one.
        /// </summary>
        internal static V.UnlockConnectorCommand Unlock(String  LocationId,
                                                        String  EVSEUId,
                                                        String  ConnectorId)

            => new (
                   Location_Id. Parse(LocationId),
                   EVSE_UId.    Parse(EVSEUId),
                   Connector_Id.Parse(ConnectorId),
                   URL.Parse("https://emsp.example.org/commands/UNLOCK_CONNECTOR/1")
               );

        #endregion

    }


    /// <summary>
    /// A charging station at a location of OCPI 2.3.0, over the wire: what it
    /// says in a StatusNotification is the status of its EVSE, and a connector
    /// an EMSP asks to have unlocked is unlocked at the station.
    /// </summary>
    [TestFixture]
    public class StationsAtLocationsOverTheWireTests : AConnectedStationTests
    {

        #region (override) Configuration

        protected override JObject Configuration
            => StationsAtLocations.With230(base.Configuration);

        #endregion

        #region (private) StatusNotification(EVSEId, ConnectorId, Status)

        /// <summary>
        /// The station says how a connector stands.
        /// </summary>
        private Task StatusNotification(Int32   EVSEId,
                                        Int32   ConnectorId,
                                        String  Status)

            => SendToTheCSMS(new JArray(2, Guid.NewGuid().ToString(), "StatusNotification", new JObject(
                                 new JProperty("timestamp",        DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")),
                                 new JProperty("connectorStatus",  Status),
                                 new JProperty("evseId",           EVSEId),
                                 new JProperty("connectorId",      ConnectorId)
                             )));

        #endregion


        #region AStatusNotificationIsTheStatusOfTheEVSE()

        /// <summary>
        /// The station cs001 stands at LOC1: what it says of its EVSE 1 is the
        /// status of the EVSE "cs001-1" of LOC1.
        /// </summary>
        [Test]
        public async Task AStatusNotificationIsTheStatusOfTheEVSE()
        {

            Assert.That((await CSMS.AddLocationAsync(StationsAtLocations.ALocation("2.3.0", "LOC1", "cs001"))).Success, Is.True);

            await StatusNotification(1, 1, "Available");

            await StationsAtLocations.Until(() => StationsAtLocations.EVSE(CSMS, "LOC1", "cs001-1")?.Value<String>("status") == "AVAILABLE",
                                            "The EVSE of the station was not made AVAILABLE.");

            await StatusNotification(1, 1, "Occupied");

            await StationsAtLocations.Until(() => StationsAtLocations.EVSE(CSMS, "LOC1", "cs001-1")?.Value<String>("status") == "CHARGING",
                                            "The EVSE of the station is not CHARGING.");

            Assert.That(CSMS.Log.Recent(200).Select(entry => entry.Message),
                        Has.Some.EqualTo("The EVSE 'cs001-1' at 'LOC1' is CHARGING now (OCPI 2.3.0)."));

        }

        #endregion

        #region AConnectorIsUnlockedAtTheStation(Answer, Result)

        /// <summary>
        /// An UNLOCK_CONNECTOR for the EVSE of the station is an UnlockConnector
        /// for its EVSE and connector, and the EMSP is told what the station
        /// answered.
        /// </summary>
        [TestCase("Unlocked",                      V.CommandResultTypes.ACCEPTED)]
        [TestCase("UnlockFailed",                  V.CommandResultTypes.FAILED)]
        [TestCase("OngoingAuthorizedTransaction",  V.CommandResultTypes.REJECTED)]
        public async Task AConnectorIsUnlockedAtTheStation(String Answer, V.CommandResultTypes Result)
        {

            Assert.That((await CSMS.AddLocationAsync(StationsAtLocations.ALocation("2.3.0", "LOC1", "cs001"))).Success, Is.True);

            await StatusNotification(2, 1, "Available");

            await StationsAtLocations.Until(() => StationsAtLocations.EVSE(CSMS, "LOC1", "cs001-2") is not null,
                                            "The EVSE of the station was not made.");

            OnCall = (action, payload, n) => action == "UnlockConnector"
                                                 ? [ new JArray(3, "{id}", new JObject(new JProperty("status", Answer))) ]
                                                 : [];

            var emsp   = RemoteParty_Id.From(CountryCode.Parse("DE"), Party_Id.Parse("GDF"), Role.EMSP);

            var result = await StationsAtLocations.Of(CSMS).UnlockConnector(
                                   emsp,
                                   StationsAtLocationsTests.Unlock("LOC1", "cs001-2", "1")
                               );

            var asked = Calls.FirstOrDefault(call => call[2]?.Value<String>() == "UnlockConnector");

            Assert.Multiple(() => {

                Assert.That(result.Result,                           Is.EqualTo(Result), result.Message.ToString());

                Assert.That(asked,                                   Is.Not.Null, "The station was not asked.");
                Assert.That(asked?[3]?.Value<Int32>("evseId"),       Is.EqualTo(2));
                Assert.That(asked?[3]?.Value<Int32>("connectorId"),  Is.EqualTo(1));

                Assert.That(CSMS.Log.Recent(200).Select(entry => entry.Message),
                            Has.Some.EqualTo($"The roaming partner '{emsp}' asked to unlock the connector '1' of the EVSE 'cs001-2' at 'LOC1' (OCPI 2.3.0), and is told {Result}: the station 'cs001' answered {Answer}."));

            });

        }

        #endregion

    }


    /// <summary>
    /// A charging station of OCPP 1.6 at a location of OCPI 2.3.0, over the
    /// wire: its connector n is the EVSE n of the location, and is unlocked as
    /// one of OCPP 2.1 is.
    /// </summary>
    [TestFixture]
    public class StationsOfOCPP16AtLocationsOverTheWireTests : AConnectedStationTests
    {

        #region (override) Subprotocol / Configuration

        protected override String Subprotocol
            => "ocpp1.6";

        protected override JObject Configuration
            => StationsAtLocations.With230(base.Configuration);

        #endregion

        #region (private) StatusNotification(ConnectorId, Status)

        /// <summary>
        /// The station says how a connector stands, in OCPP 1.6.
        /// </summary>
        private Task StatusNotification(Int32   ConnectorId,
                                        String  Status)

            => SendToTheCSMS(new JArray(2, Guid.NewGuid().ToString(), "StatusNotification", new JObject(
                                 new JProperty("connectorId",  ConnectorId),
                                 new JProperty("errorCode",    "NoError"),
                                 new JProperty("status",       Status),
                                 new JProperty("timestamp",    DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ"))
                             )));

        #endregion


        #region AStatusNotificationOfOCPP16IsTheStatusOfTheEVSE()

        /// <summary>
        /// What the station of OCPP 1.6 cs001 says of its connector 1 is the
        /// status of the EVSE "cs001-1" of LOC1 - and of its connector 0, the
        /// station as a whole, of no EVSE.
        /// </summary>
        [Test]
        public async Task AStatusNotificationOfOCPP16IsTheStatusOfTheEVSE()
        {

            Assert.That((await CSMS.AddLocationAsync(StationsAtLocations.ALocation("2.3.0", "LOC1", "cs001"))).Success, Is.True);

            await StatusNotification(1, "Available");

            await StationsAtLocations.Until(() => StationsAtLocations.EVSE(CSMS, "LOC1", "cs001-1")?.Value<String>("status") == "AVAILABLE",
                                            "The EVSE of the station was not made AVAILABLE.");

            await StatusNotification(0, "Unavailable");
            await StatusNotification(1, "SuspendedEV");

            await StationsAtLocations.Until(() => StationsAtLocations.EVSE(CSMS, "LOC1", "cs001-1")?.Value<String>("status") == "CHARGING",
                                            "The EVSE of the station is not CHARGING.");

            Assert.Multiple(() => {
                Assert.That(StationsAtLocations.EVSE(CSMS, "LOC1", "cs001-0"), Is.Null, "The connector 0, the station as a whole, was made an EVSE.");
                Assert.That(CSMS.Log.Recent(200).Select(entry => entry.Message),
                            Has.Some.EqualTo("The EVSE 'cs001-1' at 'LOC1' is CHARGING now (OCPI 2.3.0)."));
            });

        }

        #endregion

        #region AConnectorOfOCPP16IsUnlockedAtTheStation(Answer, Result)

        /// <summary>
        /// An UNLOCK_CONNECTOR for the EVSE 2 of the station of OCPP 1.6 is an
        /// UnlockConnector of OCPP 1.6 for its connector 2, and the EMSP is
        /// told what the station answered - NOT_SUPPORTED where the station
        /// cannot unlock at all.
        /// </summary>
        [TestCase("Unlocked",      V.CommandResultTypes.ACCEPTED)]
        [TestCase("UnlockFailed",  V.CommandResultTypes.FAILED)]
        [TestCase("NotSupported",  V.CommandResultTypes.NOT_SUPPORTED)]
        public async Task AConnectorOfOCPP16IsUnlockedAtTheStation(String Answer, V.CommandResultTypes Result)
        {

            Assert.That((await CSMS.AddLocationAsync(StationsAtLocations.ALocation("2.3.0", "LOC1", "cs001"))).Success, Is.True);

            await StatusNotification(2, "Available");

            await StationsAtLocations.Until(() => StationsAtLocations.EVSE(CSMS, "LOC1", "cs001-2") is not null,
                                            "The EVSE of the station was not made.");

            OnCall = (action, payload, n) => action == "UnlockConnector"
                                                 ? [ new JArray(3, "{id}", new JObject(new JProperty("status", Answer))) ]
                                                 : [];

            var emsp   = RemoteParty_Id.From(CountryCode.Parse("DE"), Party_Id.Parse("GDF"), Role.EMSP);

            var result = await StationsAtLocations.Of(CSMS).UnlockConnector(
                                   emsp,
                                   StationsAtLocationsTests.Unlock("LOC1", "cs001-2", "1")
                               );

            var asked = Calls.FirstOrDefault(call => call[2]?.Value<String>() == "UnlockConnector");

            Assert.Multiple(() => {

                Assert.That(result.Result,                           Is.EqualTo(Result), result.Message.ToString());

                Assert.That(asked,                                   Is.Not.Null, "The station was not asked.");
                Assert.That(asked?[3]?.Value<Int32>("connectorId"),  Is.EqualTo(2));
                Assert.That(asked?[3]?["evseId"],                    Is.Null, "An UnlockConnector of OCPP 1.6 names no EVSE.");

                Assert.That(CSMS.Log.Recent(200).Select(entry => entry.Message),
                            Has.Some.EqualTo($"The roaming partner '{emsp}' asked to unlock the connector '1' of the EVSE 'cs001-2' at 'LOC1' (OCPI 2.3.0), and is told {Result}: the station 'cs001' answered {Answer}."));

            });

        }

        #endregion

    }

}
