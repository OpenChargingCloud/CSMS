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

using System.Globalization;

using Newtonsoft.Json.Linq;

using cloud.charging.open.CSMS.WebPayments;

#endregion

namespace cloud.charging.open.CSMS.RoamingCharges
{

    /// <summary>
    /// One transaction at a charging station of this CSMS that a roaming
    /// partner pays for: started with a charging ticket (see
    /// <see cref="ChargingTickets.TicketUse"/>) or with a card (see
    /// <see cref="CardCharge"/>).
    /// </summary>
    /// <remarks>
    /// What the station said of it - where, from when to when, and what its
    /// meter read -, and where it stands with the charge detail record of OCPI
    /// it is once it ended.
    /// </remarks>
    public abstract class RoamingCharge
    {

        #region Data

        /// <summary>
        /// The most readings of the meter kept of one transaction: enough to
        /// settle it, and not a file without end for a station that sends a
        /// reading a second.
        /// </summary>
        public const Int32  MaxSamples  = 2000;

        #endregion

        #region Properties

        /// <summary>The charging station, by the name it connects under.</summary>
        public String              Station          { get; }

        /// <summary>The transaction, as the station - or, in OCPP 1.6, this CSMS - numbered it.</summary>
        public String              TransactionId    { get; }

        /// <summary>The OCPP the station spoke: "ocpp2.1" or "ocpp1.6".</summary>
        public String              Protocol         { get; }

        /// <summary>When this CSMS first heard of it.</summary>
        public DateTimeOffset      Seen             { get; }

        /// <summary>When it started, as the station says.</summary>
        public DateTimeOffset      Started          { get; set; }

        /// <summary>The EMSP that pays for it: "DE*GDF".</summary>
        public String?             EMSP             { get; set; }

        /// <summary>The EVSE, as OCPP counts them: from 1.</summary>
        public UInt16?             EVSEId           { get; set; }

        /// <summary>The connector of that EVSE, from 1.</summary>
        public Byte?               ConnectorId      { get; set; }

        /// <summary>Whether the station started it while it was offline.</summary>
        public Boolean             Offline          { get; set; }

        /// <summary>The meter, in Wh, when it started.</summary>
        public Decimal?            MeterStartWh     { get; set; }

        /// <summary>The meter, in Wh, when it ended - or the last reading while it runs.</summary>
        public Decimal?            MeterStopWh      { get; set; }

        /// <summary>When it ended, as the station says; null while it runs.</summary>
        public DateTimeOffset?     Ended            { get; set; }

        /// <summary>Why it ended, as the station says.</summary>
        public String?             StoppedReason    { get; set; }

        /// <summary>What the meter said, since the start, and whether the car took energy.</summary>
        public List<ChargeSample>  Samples          { get; } = [];

        /// <summary>The signed document of the meter (OCMF), the last one the station sent: the readings a tariff change is cut at.</summary>
        public String?             SignedMeterData  { get; set; }

        /// <summary>The public key of the meter, where the station sent it with its document.</summary>
        public String?             MeterPublicKey   { get; set; }

        /// <summary>The tariffs the CSMS gave it while it ran (ChangeTransactionTariff), asked or taken: each from when it held, a charging period of its own in the charge detail record.</summary>
        public List<WebPaymentTariffChange>  TariffChanges  { get; } = [];

        /// <summary>The charge detail record of OCPI it is, once it ended and one could be made.</summary>
        public JObject?            CDR              { get; set; }

        /// <summary>Where it stands with the charge detail record: see <see cref="ChargingTickets.TicketCDRStates"/>.</summary>
        public String?             CDRState         { get; set; }

        /// <summary>Why there is no charge detail record, or why the EMSP has not taken it.</summary>
        public String?             CDRProblem       { get; set; }

        /// <summary>How often the charge detail record was sent and not taken.</summary>
        public Int32               CDRAttempts      { get; set; }

        /// <summary>When it is sent again, where it was not taken.</summary>
        public DateTimeOffset?     NextCDRAttempt   { get; set; }

        /// <summary>When the EMSP took it.</summary>
        public DateTimeOffset?     CDRSent          { get; set; }

        /// <summary>The transaction, as one name: "cs001/T1".</summary>
        public String              Key
            => KeyOf(Station, TransactionId);

        /// <summary>What was charged so far, in Wh.</summary>
        public Decimal             EnergyWh
            => MeterStartWh is Decimal start && MeterStopWh is Decimal stop && stop > start
                   ? stop - start
                   : 0;

        #endregion

        #region Constructor(s)

        protected RoamingCharge(String          Station,
                                String          TransactionId,
                                String          Protocol,
                                DateTimeOffset  Seen,
                                DateTimeOffset  Started)
        {

            this.Station        = Station;
            this.TransactionId  = TransactionId;
            this.Protocol       = Protocol;
            this.Seen           = Seen;
            this.Started        = Started;

        }

        #endregion


        #region (static) KeyOf(Station, TransactionId)

        /// <summary>
        /// A transaction of a station, as one name: transactions are numbered
        /// by the station they are of.
        /// </summary>
        public static String KeyOf(String Station, String TransactionId)
            => $"{Station}/{TransactionId}";

        #endregion

        #region AddReading(At, Wh)

        /// <summary>
        /// The meter read the given Wh: the first reading is that of the start.
        /// </summary>
        public void AddReading(DateTimeOffset  At,
                               Decimal         Wh)
        {

            MeterStartWh ??= Wh;

            if (Wh >= MeterStartWh.Value && Wh > (MeterStopWh ?? Decimal.MinValue))
                MeterStopWh = Wh;

            AddSample(new ChargeSample(At, Math.Max(0, Wh - MeterStartWh.Value), null));

        }

        #endregion

        #region AddSample(Sample)

        /// <summary>
        /// Keep what the meter said. Beyond <see cref="MaxSamples"/>, every
        /// other reading is let go of - never the first and the latest, and
        /// none that says the car began or ceased to take energy: the energy
        /// charged is settled in full, however long the transaction.
        /// </summary>
        public void AddSample(ChargeSample Sample)
        {

            Samples.Add(Sample);

            if (Samples.Count <= MaxSamples)
                return;

            var       kept      = new List<ChargeSample>(MaxSamples);
            Boolean?  charging  = null;

            for (var i = 0; i < Samples.Count; i++)
            {

                var sample   = Samples[i];
                var changes  = sample.Charging.HasValue && sample.Charging != charging;

                if (i == 0 || i == Samples.Count - 1 || changes || i % 2 == 0)
                    kept.Add(sample);

                charging = sample.Charging ?? charging;

            }

            // Nothing but changes: keep the newest.
            if (kept.Count > MaxSamples)
                kept.RemoveRange(1, kept.Count - MaxSamples);

            Samples.Clear();
            Samples.AddRange(kept);

        }

        #endregion


        #region (protected) AddTo(JSON) / AddDetailsTo(JSON)

        /// <summary>
        /// What there is to say of the transaction and its charge detail
        /// record, where it is known.
        /// </summary>
        protected void AddTo(JObject JSON)
        {

            if (EMSP           is not null) JSON.Add("emsp",           EMSP);
            if (EVSEId         is not null) JSON.Add("evse",           EVSEId.Value);
            if (ConnectorId    is not null) JSON.Add("connector",      ConnectorId.Value);
            if (MeterStartWh   is not null) JSON.Add("meterStartWh",   MeterStartWh.Value);
            if (MeterStopWh    is not null) JSON.Add("meterStopWh",    MeterStopWh.Value);
            if (Ended          is not null) JSON.Add("ended",          Ended.Value.ToString("o"));
            if (StoppedReason  is not null) JSON.Add("stoppedReason",  StoppedReason);
            if (CDRState       is not null) JSON.Add("cdrState",       CDRState);
            if (CDRProblem     is not null) JSON.Add("cdrProblem",     CDRProblem);
            if (CDRAttempts    > 0)         JSON.Add("cdrAttempts",    CDRAttempts);
            if (NextCDRAttempt is not null) JSON.Add("nextCDRAttempt", NextCDRAttempt.Value.ToString("o"));
            if (CDRSent        is not null) JSON.Add("cdrSent",        CDRSent.Value.ToString("o"));
            if (CDR            is not null) JSON.Add("cdr",            CDR.DeepClone());

        }

        /// <summary>
        /// What its meter signed and said, and the tariffs it was given.
        /// </summary>
        protected void AddDetailsTo(JObject JSON)
        {

            if (SignedMeterData is not null) JSON.Add("signedMeterData", SignedMeterData);
            if (MeterPublicKey  is not null) JSON.Add("meterPublicKey",  MeterPublicKey);

            if (TariffChanges.Count > 0)
                JSON.Add("tariffChanges", new JArray(TariffChanges.Select(change => change.ToJSON())));

            if (Samples.Count > 0)
                JSON.Add("samples", new JArray(Samples.Select(sample => {
                                        var entry = new JArray(sample.At.ToString("o"), sample.EnergyWh);
                                        if (sample.Charging is Boolean charging)
                                            entry.Add(charging);
                                        return entry;
                                    })));

        }

        #endregion

        #region (protected) ReadFrom(JSON)

        /// <summary>
        /// Everything <see cref="AddTo"/> and <see cref="AddDetailsTo"/> wrote.
        /// </summary>
        protected void ReadFrom(JObject JSON)
        {

            EMSP             = JSON.Value<String>("emsp");
            Offline          = JSON.Value<Boolean?>("offline") ?? false;
            MeterStartWh     = JSON.Value<Decimal?>("meterStartWh");
            MeterStopWh      = JSON.Value<Decimal?>("meterStopWh");
            StoppedReason    = JSON.Value<String>("stoppedReason");
            CDR              = JSON["cdr"] as JObject;
            CDRState         = JSON.Value<String>("cdrState");
            CDRProblem       = JSON.Value<String>("cdrProblem");
            CDRAttempts      = JSON.Value<Int32?>("cdrAttempts") ?? 0;
            SignedMeterData  = JSON.Value<String>("signedMeterData");
            MeterPublicKey   = JSON.Value<String>("meterPublicKey");

            // A change that cannot be read is left out, not the transaction.
            foreach (var entry in (JSON["tariffChanges"] as JArray ?? []).OfType<JObject>())
                if (WebPaymentTariffChange.TryParse(entry, out var change))
                    TariffChanges.Add(change!);

            if (JSON["evse"]?.Type == JTokenType.Integer && JSON.Value<Int64>("evse") is >= 1 and <= UInt16.MaxValue)
                EVSEId = (UInt16) JSON.Value<Int64>("evse");

            if (JSON["connector"]?.Type == JTokenType.Integer && JSON.Value<Int64>("connector") is >= 1 and <= Byte.MaxValue)
                ConnectorId = (Byte) JSON.Value<Int64>("connector");

            Ended           = Timestamp(JSON, "ended",          out var ended)   ? ended   : null;
            NextCDRAttempt  = Timestamp(JSON, "nextCDRAttempt", out var next)    ? next    : null;
            CDRSent         = Timestamp(JSON, "cdrSent",        out var sent)    ? sent    : null;

            // A reading that cannot be read is left out, not the transaction.
            foreach (var entry in (JSON["samples"] as JArray ?? []).OfType<JArray>())
                if (entry.Count >= 2                                      &&
                    entry[0].Type == JTokenType.String                    &&
                    DateTimeOffset.TryParse(entry[0].Value<String>(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var at) &&
                    entry[1].Type is JTokenType.Integer or JTokenType.Float)
                {
                    AddSample(new ChargeSample(at,
                                               entry[1].Value<Decimal>(),
                                               entry.Count >= 3 && entry[2].Type == JTokenType.Boolean ? entry[2].Value<Boolean>() : null));
                }

        }

        #endregion

        #region (protected static) Timestamp(JSON, Name, out Value)

        protected static Boolean Timestamp(JObject JSON, String Name, out DateTimeOffset? Value)
        {

            Value = null;

            if (JSON.Value<String>(Name) is String text &&
                DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var timestamp))
            {
                Value = timestamp;
                return true;
            }

            return false;

        }

        #endregion

    }

}
