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

using System.Net.WebSockets;
using System.Text;

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using cloud.charging.open.protocols.WWCP.Node.TestKit;
using cloud.charging.open.protocols.WWCP.Node.Logins;

#endregion

namespace cloud.charging.open.CSMS.Tests
{

    /// <summary>
    /// DNS over OCPP at the CSMS (white paper "DNS over OCPP", chapter 5): a
    /// station asks the CSMS with ResolveDNS - over OCPP 2.1 as itself, over
    /// OCPP 2.0.1 and 1.6 as a DataTransfer -, and the CSMS answers from the
    /// zone of its resolver for the nodes below.
    /// </summary>
    /// <remarks>
    /// A plain WebSocket client stands in for the station.
    /// </remarks>
    [TestFixture]
    public class DNSOverOCPPTests : ACSMSTests
    {

        #region Data

        private const String ThePassword = "a-password-long-enough-for-ocpp";

        #endregion

        #region (override) Configuration

        protected override JObject Configuration
        {
            get
            {

                var configuration = TestCSMSs.Offline;

                configuration.Add(new JProperty("dns", JObject.Parse("""
                                                    { "servers": [],
                                                      "ocppResolver": { "enabled": true,
                                                                        "zone": { "name": "station.internal", "records": [ "csms 300 IN A 10.10.0.9" ] } } }
                                                    """)));

                configuration.Add(new JProperty("webSocketServer", new JObject(
                    new JProperty("enabled",           true),
                    new JProperty("address",           "127.0.0.1"),
                    new JProperty("port",              TestPorts.Free().ToUInt16()),
                    new JProperty("clientAuthentication",  new JArray("httpAuthWithoutTLS")),
                    new JProperty("subprotocols",      new JArray("ocpp2.1", "ocpp2.0.1", "ocpp1.6"))
                )));

                return configuration;

            }
        }

        #endregion

        #region (private) AStationAsks(Subprotocol, Name)

        private static Byte[] QueryFor(String Name)
        {
            using var stream = new MemoryStream();
            DNSPacket.Query(DNSServiceName.Parse(Name), 4096, true, DNSResourceRecordTypes.A).Serialize(stream, false, []);
            return stream.ToArray();
        }

        /// <summary>
        /// A station signed in with a password asks the CSMS for the address of
        /// the given name, in the given subprotocol: the DNS message it is
        /// answered with.
        /// </summary>
        private async Task<DNSPacket> AStationAsks(String Subprotocol, String Name)
        {

            Assert.That(CSMS.WebSocketLogins.TrySetPasswordAuthentication(User_Id.Parse("cs001"), ThePassword, null, null, out var error), Is.True, error);

            using var station = new ClientWebSocket();

            station.Options.AddSubProtocol(Subprotocol);
            station.Options.SetRequestHeader("Authorization", "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes($"cs001:{ThePassword}")));

            await station.ConnectAsync(new Uri($"ws://127.0.0.1:{CSMS.OCPPServerSettings.TCPPort}/cs001"), CancellationToken.None);

            Assert.That(station.SubProtocol, Is.EqualTo(Subprotocol));

            var data     = new JObject(new JProperty("queries", new JArray(Convert.ToBase64String(QueryFor(Name)))),
                                       new JProperty("timeout", 6));

            var request  = Subprotocol == "ocpp2.1"
                               ? new JArray(2, "asked-1", "ResolveDNS", data)
                               : new JArray(2, "asked-1", "DataTransfer", new JObject(
                                                 new JProperty("vendorId",   "cloud.charging.open.dns"),
                                                 new JProperty("messageId",  "ResolveDNS"),
                                                 new JProperty("data",       data)
                                             ));

            await station.SendAsync(Encoding.UTF8.GetBytes(request.ToString(Newtonsoft.Json.Formatting.None)), WebSocketMessageType.Text, true, CancellationToken.None);

            using var patience  = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var buffer          = new Byte[1 << 16];

            while (true)
            {

                var text = new StringBuilder();
                WebSocketReceiveResult result;

                do
                {
                    result = await station.ReceiveAsync(buffer, patience.Token);
                    text.Append(Encoding.UTF8.GetString(buffer, 0, result.Count));
                }
                while (!result.EndOfMessage);

                var frame = JArray.Parse(text.ToString());

                // Whatever the CSMS asks by itself in between is not the answer.
                if (frame[1]?.Value<String>() != "asked-1")
                    continue;

                station.Abort();

                Assert.That(frame[0]!.Value<Int32>(), Is.EqualTo(3), $"ResolveDNS was answered with an error: {frame}");

                var answers = (Subprotocol == "ocpp2.1"
                                   ? frame[2]
                                   : frame[2]?["data"])?["answers"] as JArray;

                Assert.That(answers, Has.Count.EqualTo(1), frame.ToString());

                return DNSPacket.Parse(IPSocket.Zero, IPSocket.Zero, new MemoryStream(Convert.FromBase64String(answers![0].Value<String>()!)));

            }

        }

        #endregion


        #region TheCSMSAnswersAStationFromTheZoneOfItsResolver(Subprotocol)

        /// <summary>
        /// The CSMS answers a station's ResolveDNS from the zone of its
        /// resolver for the nodes below - in every version of OCPP its station
        /// port speaks.
        /// </summary>
        [TestCase("ocpp2.1")]
        [TestCase("ocpp2.0.1")]
        [TestCase("ocpp1.6")]
        public async Task TheCSMSAnswersAStationFromTheZoneOfItsResolver(String Subprotocol)
        {

            var answer = await AStationAsks(Subprotocol, "csms.station.internal");

            Assert.Multiple(() => {
                Assert.That(answer.ResponseCode,                                       Is.EqualTo(DNSResponseCodes.NoError));
                Assert.That(answer.AnswerRRs.OfType<A>().Select(a => a.IPv4Address.ToString()),
                                                                                       Is.EqualTo(new[] { "10.10.0.9" }));
            });

        }

        #endregion

    }

}
