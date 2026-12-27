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

using org.GraphDefined.Vanaheimr.CLI;
using org.GraphDefined.Vanaheimr.Illias;

using cloud.charging.open.protocols.WWCP.Node.Web;

using RoamingNetwork_Id = cloud.charging.open.protocols.WWCP.POI.RoamingNetwork_Id;

#endregion

namespace cloud.charging.open.CSMS.CommandLine
{

    /// <summary>
    /// What the roaming network was seen to say last of its EV Taler prices:
    /// looked at, and forgotten by hand.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A server of the roaming network saying an older price than one seen
    /// before is passed over, also after a restart. An operator that begins
    /// the count of its price statements anew says nothing but older ones: its
    /// EVSEs are not sold for EV Taler any more, until what was seen is
    /// forgotten here. All of the network at once - and from then on the first
    /// valid answer is taken, also that of a server that stayed behind.
    /// </para>
    /// <para>
    /// Looking is at the roaming's permission to read; forgetting at the one
    /// to edit it, which only the administrators have unless the file says
    /// otherwise: it decides which prices are believed. The console may do
    /// everything.
    /// </para>
    /// </remarks>
    /// <param name="CLI">The command line.</param>
    public class EVTalerCommand(CSMSCLI CLI) : ACLICommand<CSMSCLI>(CLI),
                                               ICLICommand
    {

        #region Data

        /// <summary>
        /// The name this is typed as.
        /// </summary>
        public const String CommandName = "evTaler";

        private static readonly String[] Verbs = [ "seen", "forget" ];

        #endregion

        #region Suggest(Arguments)

        public override IEnumerable<SuggestionResponse> Suggest(String[] Arguments)
        {

            if (Arguments.Length == 1)
                return CommandName.StartsWith(Arguments[0], StringComparison.OrdinalIgnoreCase)
                           ? [ SuggestionResponse.CommandCompleted(CommandName) ]
                           : [];

            if (Arguments.Length == 2 && String.Equals(Arguments[0], CommandName, StringComparison.OrdinalIgnoreCase))
                return Verbs.Where (verb => verb.StartsWith(Arguments[1], StringComparison.OrdinalIgnoreCase)).
                             Select(verb => SuggestionResponse.ParameterCompleted($"{CommandName} {verb}"));

            return [];

        }

        #endregion

        #region Execute(Arguments, CancellationToken)

        public override Task<String[]> Execute(String[]           Arguments,
                                               CancellationToken  CancellationToken)
        {

            var rest   = Arguments.Skip(1).ToArray();
            var verb   = rest.Length == 0 ? "seen" : rest[0].ToLowerInvariant();

            var needs  = verb == "forget"
                             ? Permission.Edit(CSMSAccess.Roaming)
                             : Permission.Read(CSMSAccess.Roaming);

            if (!cli.MayDo(needs, CommandName, out var refused))
                return Task.FromResult<String[]>([ refused ]);

            return Task.FromResult(verb switch {
                                       "seen"   when rest.Length <= 1  => Seen(),
                                       "forget" when rest.Length == 2  => Forget(rest[1]),
                                       _                               => [ $"Usage: {Help()}" ]
                                   });

        }

        #endregion

        #region Help()

        public override String Help()

            => $"{CommandName} [seen | forget <roaming network>] - what the roaming network was seen to say last of its EV Taler prices, " +
                "which no older one is taken after; and to forget it, where an operator began counting its prices anew";

        #endregion


        #region (private) Seen()

        private String[] Seen()
        {

            if (!cli.CSMS.EVTalerOffered)
                return [ "This CSMS offers no EV Taler." ];

            var networks = cli.CSMS.EVTalerSeen;

            return networks.Count == 0
                       ? [ "No EV Taler price of a roaming network was seen yet." ]
                       : [ .. networks.Select(network => $"{network.Id}: revision {network.Revision}, attested at {network.AttestedAt}, " +
                                                         $"with {network.PriceStatements} price statement(s)") ];

        }

        #endregion

        #region (private) Forget(RoamingNetwork)

        private String[] Forget(String RoamingNetwork)
        {

            if (!cli.CSMS.EVTalerOffered)
                return [ "This CSMS offers no EV Taler." ];

            if (!RoamingNetwork_Id.TryParse(RoamingNetwork, out var networkId))
                return [ $"'{RoamingNetwork}' is no id of a roaming network." ];

            if (!cli.CSMS.ForgetEVTalerSeen(networkId, out var written))
                return [ $"Nothing was seen of the roaming network '{networkId}'. 'evTaler seen' says of which something was." ];

            cli.Node.Log.Notice($"{cli.Caller.Asker} made this CSMS forget the EV Taler prices seen of the roaming network '{networkId}': the next valid ones are taken, also older ones.",
                                cli.Caller.Tags("evtaler", "poi", "security"));

            return [ $"The EV Taler prices seen of the roaming network '{networkId}' are forgotten: the next valid ones are taken, also older ones.",
                     .. written
                            ? Array.Empty<String>()
                            : [ "But it could not be written down, the log says why: at the next start they are known again." ] ];

        }

        #endregion

    }

}
