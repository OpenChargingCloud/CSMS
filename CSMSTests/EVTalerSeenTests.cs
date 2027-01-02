/*
 * Copyright (c) 2014-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

using System.Security.Cryptography;

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.CLI;
using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.Mail;

using cloud.charging.open.protocols.WWCP.Node.CommandLine;
using cloud.charging.open.protocols.WWCP.Node.Logging;
using cloud.charging.open.protocols.WWCP.Node.TestKit;
using cloud.charging.open.protocols.WWCP.POI;

using cloud.charging.open.CSMS.CommandLine;
using cloud.charging.open.CSMS.WebPayments;

#endregion

namespace cloud.charging.open.CSMS.Tests
{

    /// <summary>
    /// What the roaming network was seen to say last of its EV Taler prices,
    /// kept between starts: read at the start, put aside where it cannot be,
    /// written only where something new was seen, and forgotten by hand. That
    /// a server saying an older price is passed over after a restart, too, is
    /// tested with a roaming network, in the InteropTests of CSMSCLI.
    /// </summary>
    [TestFixture]
    public class EVTalerSeenTests : ACSMSTests
    {

        #region Data

        private const String  KeyFile  = "evtaler-settlement.key.pem";

        private String SeenFile
            => Path.Combine(Directory, CSMS.WebPaymentsDirectoryName, CSMS.EVTalerSeenFileName);

        #endregion

        #region (override) Configuration

        /// <summary>
        /// A payment page offering EV Taler in the roaming network "rn1",
        /// which no test here asks anything.
        /// </summary>
        protected override JObject Configuration
        {
            get
            {

                using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

                System.IO.Directory.CreateDirectory(Directory);
                File.WriteAllText(Path.Combine(Directory, KeyFile), key.ExportECPrivateKeyPem());

                Assert.That(CSMS.TryReadSettlementKey(Path.Combine(Directory, KeyFile), out var settlementKey, out _, out var error), Is.True, error);

                var trustAnchor    = new RoamingNetworkTrustAnchor(RoamingNetwork_Id.Parse("rn1"),
                                                                   [ URL.Parse("http://127.0.0.1:9/RNs/rn1") ],
                                                                   [ POIPublicKey.From(settlementKey!).Id ]);

                var configuration  = base.Configuration;

                configuration["webPayments"] = new JObject(
                                                   new JProperty("enabled",   true),
                                                   new JProperty("address",   "127.0.0.1"),
                                                   new JProperty("port",      TestPorts.Free().ToUInt16()),
                                                   new JProperty("evTaler",   new JObject(
                                                       new JProperty("trustAnchor",          trustAnchor.ToURL()),
                                                       new JProperty("operatorId",           "DE*GEF"),
                                                       new JProperty("merchantURL",          "https://taler.example/instances/csms/"),
                                                       new JProperty("merchantAccessToken",  "secret-token:tests"),
                                                       new JProperty("settlementKeyFile",    KeyFile)
                                                   ))
                                               );

                return configuration;

            }
        }

        #endregion

        #region (private) SeenOf(Networks) / SaidOfEVTaler()

        /// <summary>
        /// What was seen of the given roaming networks: their versions, and no
        /// price statement.
        /// </summary>
        private static String SeenOf(params (String Id, UInt64 Revision)[] Networks)

            => new JObject(new JProperty("roamingNetworks", new JArray(
                   Networks.Select(network => new JObject(
                                                  new JProperty("roamingNetworkId",  network.Id),
                                                  new JProperty("commitId",          new String('a', 64)),
                                                  new JProperty("revision",          network.Revision),
                                                  new JProperty("attestedAt",        "2026-12-27T10:00:00.000Z"),
                                                  new JProperty("priceStatements",   new JArray())
                                              ))
               ))).ToString();

        /// <summary>
        /// Every warning of this CSMS about the file, from its start on.
        /// </summary>
        private String[] WarningsOfTheFile()

            => [ .. CSMS.Log.Recent(1000).
                             Where (entry => entry.Level >= LogLevel.Warning &&
                                             entry.Message.Contains(CSMS.EVTalerSeenFileName, StringComparison.Ordinal)).
                             Select(entry => entry.Message) ];

        #endregion

        #region (private) OverSSHAs(Name, Role) / Run(CLI, CommandLine)

        private async Task<CSMSCLI> OverSSHAs(String  Name,
                                              String  Role)
        {

            Assert.That(CSMS.ExtAPI.TryGetOrganization(Organization_Id.Parse(CSMS.DefaultOrganization), out var organization), Is.True);

            await CSMS.ExtAPI.CreateUser(
                      User_Id.Parse(Name),
                      I18NString.Create(Languages.en, Name),
                      SimpleEMailAddress.Parse($"{Name}@localhost"),
                      User2OrganizationEdgeLabel.IsMember,
                      (Organization) organization!,
                      Password:                  "correct-horse-battery-" + Guid.NewGuid().ToString("N")[..8],
                      SkipDefaultNotifications:  true,
                      SkipNewUserEMail:          true,
                      SkipNewUserNotifications:  true,
                      AcceptedEULA:              DateTimeOffset.UtcNow.AddSeconds(-1),
                      IsAuthenticated:           true
                  );

            Assert.That(CSMS.ExtAPI.TryGetUser     (User_Id.     Parse(Name), out var account),  Is.True);
            Assert.That(CSMS.ExtAPI.TryGetUserGroup(UserGroup_Id.Parse(Role), out var group),    Is.True);

            var joined = await CSMS.ExtAPI.AddUserToUserGroup((User) account!, User2UserGroupEdgeLabel.IsMember, (UserGroup) group!);

            Assert.That(joined.IsSuccess, Is.True);

            return new (CSMS,
                        new VT100Terminal((bytes, cancellationToken) => ValueTask.CompletedTask),
                        new CLICaller(account!, null!));

        }

        private static async Task<String> Run(CSMSCLI  CLI,
                                              String   CommandLine)
        {

            var lines = String.Join(Environment.NewLine, await CLI.Execute(CommandLine));

            TestContext.Out.WriteLine($"> {CommandLine}");
            TestContext.Out.WriteLine(lines);

            return lines;

        }

        #endregion


        #region AFirstStart_HasSeenNothing_AndSaysNothingOfIt()

        [Test]
        public async Task AFirstStart_HasSeenNothing_AndSaysNothingOfIt()
        {

            using var console = new CSMSCLI(CSMS);

            Assert.That(CSMS.EVTalerOffered,            Is.True);
            Assert.That(CSMS.EVTalerSeen,               Is.Empty);
            Assert.That(WarningsOfTheFile(),            Is.Empty);
            Assert.That(File.Exists(SeenFile),          Is.False);
            Assert.That(await Run(console, "evTaler"),  Does.Contain("No EV Taler price of a roaming network was seen yet"));

        }

        #endregion

        #region WhatWasSeen_IsReadAtTheStart()

        [Test]
        public async Task WhatWasSeen_IsReadAtTheStart()
        {

            await RestartTheCSMS(() => {
                System.IO.Directory.CreateDirectory(Path.GetDirectoryName(SeenFile)!);
                File.WriteAllText(SeenFile, SeenOf(("rn1", 7)));
            });

            using var console = new CSMSCLI(CSMS);

            Assert.That(CSMS.EVTalerSeen.Select(network => (network.Id.ToString(), network.Revision)),
                                                             Is.EqualTo(new[] { ("rn1", 7UL) }));
            Assert.That(WarningsOfTheFile(),                 Is.Empty);
            Assert.That(await Run(console, "evTaler seen"),  Does.Contain("rn1: revision 7, attested at 2026-12-27T10:00:00.000Z, with 0 price statement(s)"));

        }

        #endregion

        #region AFileThatCannotBeRead_IsPutAside_AndSaid(Text)

        /// <summary>
        /// A file that cannot be read stops no start, but is never let go of in
        /// silence: it is kept beside, and the log says that older prices are
        /// taken again. One that is empty, as a crash may leave it, is such a
        /// file.
        /// </summary>
        [TestCase("")]
        [TestCase("{ \"roamingNetworks\": [ {")]
        [TestCase("{}")]
        [TestCase("{ \"roamingNetworks\": [ { \"roamingNetworkId\": \"rn1\", \"revision\": \"many\" } ] }")]
        public async Task AFileThatCannotBeRead_IsPutAside_AndSaid(String Text)
        {

            await RestartTheCSMS(() => {
                System.IO.Directory.CreateDirectory(Path.GetDirectoryName(SeenFile)!);
                File.WriteAllText(SeenFile, Text);
            });

            Assert.Multiple(() => {
                Assert.That(CSMS.EVTalerSeen,                               Is.Empty);
                Assert.That(File.Exists(SeenFile),                          Is.False);
                Assert.That(File.ReadAllText(SeenFile + ".unreadable"),     Is.EqualTo(Text));
                Assert.That(WarningsOfTheFile(),                            Has.Length.EqualTo(1).And.Some.Contains("also an older one"));
            });

        }

        #endregion

        #region WhatWasSeen_IsForgottenByHand_ForGood()

        /// <summary>
        /// Forgotten of one roaming network and not of another, by the console
        /// and not by a cpo - who may look -, and not known again at the next
        /// start.
        /// </summary>
        [Test]
        public async Task WhatWasSeen_IsForgottenByHand_ForGood()
        {

            await RestartTheCSMS(() => {
                System.IO.Directory.CreateDirectory(Path.GetDirectoryName(SeenFile)!);
                File.WriteAllText(SeenFile, SeenOf(("rn1", 7), ("rn2", 3)));
            });

            String[] Seen()
                => [ .. CSMS.EVTalerSeen.Select(network => network.Id.ToString()) ];

            String  forgotten;

            using (var console = new CSMSCLI(CSMS))
            using (var cpo     = await OverSSHAs("carla", "cpo"))
            {

                Assert.That(await Run(cpo,     "evTaler"),             Does.Contain("rn1: revision 7"));
                Assert.That(await Run(cpo,     "evTaler forget rn1"),  Does.Contain("'carla' may not do that here"));
                Assert.That(await Run(console, "evTaler forget"),      Does.StartWith("Usage: "));
                Assert.That(await Run(console, "evTaler forget rn3"),  Does.Contain("Nothing was seen of the roaming network 'rn3'"));
                Assert.That(Seen(),                                    Is.EqualTo(new[] { "rn1", "rn2" }));

                forgotten = await Run(console, "evTaler forget rn1");

                Assert.That(await Run(console, "evTaler forget rn1"),  Does.Contain("Nothing was seen of the roaming network 'rn1'"));

            }

            Assert.Multiple(() => {
                Assert.That(forgotten,                                 Does.Contain("'rn1' are forgotten").And.Not.Contain("could not be written"));
                Assert.That(Seen(),                                    Is.EqualTo(new[] { "rn2" }));
                Assert.That(CSMS.Log.Recent(1000).Select(entry => entry.Message),
                                                                       Has.Exactly(1).Contains("made this CSMS forget the EV Taler prices seen of the roaming network 'rn1'"));
                Assert.That(OwnerOnlyChecks.OthersMayGetIn(SeenFile),  Is.Empty);
            });

            await RestartTheCSMS();

            Assert.That(Seen(),                                        Is.EqualTo(new[] { "rn2" }), "forgotten until the next start only");

        }

        #endregion

        #region TheFile_IsWritten_OnlyWhereSomethingChanged_AndAgainWhereItCouldNotBe()

        [Test]
        public void TheFile_IsWritten_OnlyWhereSomethingChanged_AndAgainWhereItCouldNotBe()
        {

            Assert.That(LastSeenVersions.TryParse(SeenOf(("rn1", 7), ("rn2", 3)), out var seen, out var error), Is.True, error);

            var folder    = Path.Combine(Directory, "kept");
            var path      = Path.Combine(folder, "evtaler-seen.json");
            var problems  = new List<String>();
            var store     = new EVTalerSeenStore(path);
            store.OnProblem += problems.Add;

            // A file where the directory is to be: nothing can be written.
            File.WriteAllText(folder, "in the way");

            Assert.That(store.Save(seen!),                             Is.False);
            Assert.That(problems,                                      Has.Some.Contains("could not be written"));

            File.Delete(folder);

            Assert.That(store.Save(seen!),                             Is.True, "not tried again");
            Assert.That(new EVTalerSeenStore(path).Load().ToJSON().ToString(), Is.EqualTo(seen!.ToJSON().ToString()));

            // The same again is not written: the file taken away stays away.
            File.Delete(path);

            Assert.That(store.Save(seen!),                             Is.True);
            Assert.That(File.Exists(path),                             Is.False, "written although nothing changed");

            seen!.Forget(RoamingNetwork_Id.Parse("rn2"));

            Assert.That(store.Save(seen!),                             Is.True);
            Assert.That(File.ReadAllText(path),                        Does.Contain("rn1").And.Not.Contain("rn2"));
            Assert.That(File.Exists(path + ".tmp"),                    Is.False);

        }

        #endregion

    }


    /// <summary>
    /// The command of the EV Taler prices, at a CSMS that offers no EV Taler.
    /// </summary>
    [TestFixture]
    public class NoEVTalerTests : ACSMSTests
    {

        [TestCase("evTaler")]
        [TestCase("evTaler forget rn1")]
        public async Task TheCommandSaysSo(String CommandLine)
        {
            using var console = new CSMSCLI(CSMS);
            Assert.That(await console.Execute(CommandLine), Is.EqualTo(new[] { "This CSMS offers no EV Taler." }));
        }

    }

}
