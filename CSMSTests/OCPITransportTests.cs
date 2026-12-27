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

using cloud.charging.open.protocols.OCPI;
using cloud.charging.open.protocols.OCPI.Node;

using cloud.charging.open.CSMS.Configuration;

#endregion

namespace cloud.charging.open.CSMS.Tests
{

    /// <summary>
    /// "ocpi.transport" and "ocpi.partnerTransports": whether OCPI is spoken over
    /// HTTPS with a token, or over a WebSocket or SSH.
    /// </summary>
    [TestFixture]
    public class OCPITransportTests
    {

        private static readonly Party_Idv3  one      = Party_Idv3.Parse("DEAAA");
        private static readonly Party_Idv3  another  = Party_Idv3.Parse("DEBBB");

        private static OCPITransports? Read(String JSON)
        {
            Assert.That(OCPIConfiguration.TryParse(JObject.Parse(JSON), out var section, out var error), Is.True, error);
            return section!.Transports;
        }


        #region NothingSaid_IsAutomatic_AndNotWritten()

        [Test]
        public void NothingSaid_IsAutomatic_AndNotWritten()
        {

            Assert.That(Read("{}"), Is.Null);

            Assert.Multiple(() => {
                Assert.That(OCPITransports.Automatic.For(one),            Is.EqualTo(OCPITransport.Auto));
                Assert.That(OCPITransports.Automatic.MayUseHTTPS(one),    Is.True);
                Assert.That(OCPITransports.Automatic.MayUseLines(one),    Is.True);
                Assert.That(new OCPIConfiguration().ToJSON().ContainsKey("transport"),  Is.False);
            });

        }

        #endregion

        #region OneForAll_AndAnotherForSome(...)

        [TestCase("https",           OCPITransport.HTTPS,           true,   false)]
        [TestCase("websocketOrSSH",  OCPITransport.WebSocketOrSSH,  false,  true )]
        [TestCase("WebSocketOrSSH",  OCPITransport.WebSocketOrSSH,  false,  true )]
        [TestCase("auto",            OCPITransport.Auto,            true,   true )]
        public void OneForAll_AndAnotherForSome(String Said, OCPITransport Transport, Boolean HTTPS, Boolean Lines)
        {

            var forAll   = Read($"{{ 'transport': '{Said}' }}")!;
            var forSome  = Read($"{{ 'transport': 'https', 'partnerTransports': {{ 'de*aaa': '{Said}' }} }}")!;

            Assert.Multiple(() => {

                foreach (var transports in new[] { forAll, forSome })
                {
                    Assert.That(transports.For(one),          Is.EqualTo(Transport));
                    Assert.That(transports.MayUseHTTPS(one),  Is.EqualTo(HTTPS));
                    Assert.That(transports.MayUseLines(one),  Is.EqualTo(Lines));
                }

                Assert.That(forAll. For(another),  Is.EqualTo(Transport));
                Assert.That(forSome.For(another),  Is.EqualTo(OCPITransport.HTTPS));

            });

        }

        #endregion

        #region WhatIsWritten_IsReadAgain()

        [Test]
        public void WhatIsWritten_IsReadAgain()
        {

            Assert.That(OCPIConfiguration.TryParse(JObject.Parse("{ 'transport': 'websocketOrSSH', 'partnerTransports': { 'DE-AAA': 'https' } }"), out var section, out var error), Is.True, error);

            var written = section!.ToJSON();
            var again   = Read(written.ToString())!;

            Assert.Multiple(() => {
                Assert.That(written.Value<String>("transport"),              Is.EqualTo("websocketOrSSH"));
                Assert.That(written["partnerTransports"]?["DE-AAA"]?.ToString(),  Is.EqualTo("https"));
                Assert.That(again.For(one),                                  Is.EqualTo(OCPITransport.HTTPS));
                Assert.That(again.For(another),                              Is.EqualTo(OCPITransport.WebSocketOrSSH));
            });

        }

        #endregion

        #region WhatIsNoWay_StopsTheStart(...)

        [TestCase("{ 'transport': 'carrier pigeon' }",                                    "ocpi.transport")]
        [TestCase("{ 'transport': true }",                                                "ocpi.transport")]
        [TestCase("{ 'partnerTransports': 'https' }",                                     "ocpi.partnerTransports")]
        [TestCase("{ 'partnerTransports': { 'nobody at all': 'https' } }",                "nobody at all")]
        [TestCase("{ 'partnerTransports': { 'DE-AAA': 'ssh' } }",                         "ocpi.partnerTransports.DE-AAA")]
        [TestCase("{ 'partnerTransports': { 'DE-AAA': 'https', 'DE*AAA': 'auto' } }",     "twice")]
        public void WhatIsNoWay_StopsTheStart(String JSON, String Says)
        {
            Assert.That(OCPIConfiguration.TryParse(JObject.Parse(JSON), out _, out var error), Is.False);
            Assert.That(error, Does.Contain(Says));
        }

        #endregion

    }

}
