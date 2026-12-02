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

#endregion

namespace cloud.charging.open.CSMS.Tests
{

    /// <summary>
    /// The route the page of the OCPI server sits on: the server the EMSPs
    /// connect to, hosted on the station port.
    /// </summary>
    public class OCPIServerAPITests : ACSMSTests
    {

        #region (private) Root

        private const String Root = "/api/v1/configuration/ocpi-server";

        #endregion


        #region TheServerSaysItIsHostedOnTheStationPort()

        [Test]
        public async Task TheServerSaysItIsHostedOnTheStationPort()
        {

            using var http = await SignedIn();

            var server = await GetJSON(http, Root);

            Assert.Multiple(() => {

                Assert.That(server.Value<String>("protocol"),  Is.EqualTo("OCPI"));
                Assert.That(server.Value<String>("hostedOn"),  Is.Not.Null.And.Not.Empty);
                Assert.That(server["versions"]?.Values<String>(), Is.Not.Empty);
                Assert.That(server["subprotocols"]?.Values<String>(), Is.Not.Empty);

            });

        }

        #endregion

        #region NobodySignedInSeesNoneOfIt()

        [Test]
        public async Task NobodySignedInSeesNoneOfIt()
        {

            using var http = Anonymous();

            var response = await http.GetAsync(Root);

            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));

        }

        #endregion

        #region ItsLoginsAreTheStationPortsAlone()

        /// <summary>
        /// The logins and accepted chains of a hosted server are its host's,
        /// and a right to roaming is no right to let a charging station in:
        /// they are not below the OCPI server's root.
        /// </summary>
        [Test]
        public async Task ItsLoginsAreTheStationPortsAlone()
        {

            using var http = await SignedIn();

            foreach (var path in new[] { $"{Root}/logins", $"{Root}/trust", $"{Root}/groups" })
            {
                var response = await http.GetAsync(path);
                Assert.That(response.IsSuccessStatusCode, Is.False, $"GET {path}");
            }

        }

        #endregion

        #region ItsPortIsTheStationPorts()

        /// <summary>
        /// A hosted server has its host's port: changing it here is refused,
        /// and says where it is changed.
        /// </summary>
        [Test]
        public async Task ItsPortIsTheStationPorts()
        {

            using var http = await SignedIn();

            var response = await http.PutAsync(Root, JSONBody(new JProperty("port", 9501)));

            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
            Assert.That(await response.Content.ReadAsStringAsync(), Does.Contain("subprotocols"));

        }

        #endregion

        #region ItsVersionsAreItsOwn()

        /// <summary>
        /// Of its own a hosted server has the versions it offers: saved, and
        /// what comes back.
        /// </summary>
        [Test]
        public async Task ItsVersionsAreItsOwn()
        {

            using var http = await SignedIn();

            var offered = (await GetJSON(http, Root))["subprotocols"]!.Values<String>().ToArray();
            var fewer   = offered.Take(1).ToArray();

            var response = await http.PutAsync(Root, JSONBody(new JProperty("subprotocols", new JArray(fewer))));

            Assert.That(response.IsSuccessStatusCode, Is.True, await response.Content.ReadAsStringAsync());

            var saved = JObject.Parse(await response.Content.ReadAsStringAsync());

            Assert.That(saved["subprotocols"]?.Values<String>(), Is.EquivalentTo(fewer));

        }

        #endregion

    }

}
