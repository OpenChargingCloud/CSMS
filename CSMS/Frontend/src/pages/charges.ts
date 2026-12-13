import { api, type ChargeTariffChange, type ChargeUnderWay, type ChargesUnderWay, type TariffOffer } from '../api/client';
import { auth } from '../auth';
import type { Page } from '@node/router';
import { mayButNot, reloadButton, shell } from '@node/shell';
import { errorMessage, formatTimestamp } from '@node/ui';
import { html, nothing, render, repeat, type TemplateResult } from '@node/view';

/**
 * The charges paid for on the payment page that run, the tariff each is
 * under, and another tariff for one of them: ChangeTransactionTariff of OCPP
 * 2.1, answered once the station said whether it took it.
 *
 * Read at the stations' permission, a tariff given at the permission to run
 * them - as stopping a charge is. A cheaper tariff of the EVSE reaches a
 * charge by itself; this page is for anything else, a dearer one too.
 */
/** The time of day of a moment, for one on the day its charge started. */
const timeOfDay = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' });

export const chargesPage: Page = {

    title: 'Charges under way',

    render({ root }) {

        const content = shell(root, {
            active:    '/charges',
            title:     'Charges under way',
            subtitle:  'The charges paid for on the payment page that run, and the tariff each is under.',
            actions:   reloadButton(() => load())
        });

        render(content, html`<div class="loading">Loading ...</div>`);

        const mayChange = auth.can('stations', 'run');

        let cancelled  = false;
        let held:      ChargesUnderWay | null = null;
        let asking     = false;


        /** Why a charge cannot be given another tariff, where it cannot. */
        function whyNot(charge: ChargeUnderWay): string | null {
            if (charge.canChange)                 return null;
            if (!charge.connected)                return 'The station is not connected';
            if (charge.state !== 'charging')      return 'The charge does not run yet, or any more';
            return 'It was paid for without a tariff of OCPI';
        }

        /** The tariffs a charge may be given: those of its currency, but the one it is under. */
        function offersFor(charge: ChargeUnderWay): TariffOffer[] {
            return held!.tariffs.filter(tariff => (charge.currency === null || tariff.currency === charge.currency) &&
                                                  tariff.version !== charge.tariffVersion);
        }

        /**
         * A moment of a charge: the time of day where it is the day the charge
         * started - most of them are -, the whole moment where not. The whole
         * moment is behind it either way.
         */
        function moment(iso: string, started: string | null): TemplateResult {
            const sameDay = started !== null && new Date(iso).toDateString() === new Date(started).toDateString();
            return html`<span title=${formatTimestamp(iso)}>${sameDay ? formatTimestamp(iso, timeOfDay) : formatTimestamp(iso)}</span>`;
        }

        function change(one: ChargeTariffChange, started: string | null): TemplateResult {
            const by     = one.why === 'cheaper' ? 'cheaper, by itself' : one.why === 'operator' ? 'by hand' : one.why;
            const state  = one.readAt   ? html`<span class="chip ok">from ${moment(one.readAt, started)}</span>`
                         : one.accepted ? html`<span class="chip ok">taken ${moment(one.accepted, started)}</span>`
                         :                html`<span class="chip warn">asked ${moment(one.asked, started)}</span>`;
            // The id of OCPI, the version behind it: as the station was given it.
            return html`<li><code title=${one.tariffId}>${one.tariffId.split('@')[0]}</code> ${by} ${state}</li>`;
        }

        function chargeRow(charge: ChargeUnderWay): TemplateResult {

            const why     = whyNot(charge);
            const offers  = offersFor(charge);

            return html`
                <tr data-station="${charge.station}" data-transaction="${charge.transactionId ?? ''}">
                    ${mayChange ? html`
                        <td>
                            <select class="charge-tariff" ?disabled=${why !== null || offers.length === 0 || asking}
                                    aria-label="The tariff to give it">
                                ${offers.map(tariff => html`<option value="${tariff.id}">${tariff.id}: ${tariff.prices}</option>`)}
                            </select>
                            <button type="button" class="btn small charge-change"
                                    ?disabled=${why !== null || offers.length === 0 || asking}
                                    title=${why ?? (offers.length === 0 ? 'No other tariff in its currency' : nothing)}
                                    @click=${(event: Event) => void changeTariff(charge, event)}>Change tariff</button>
                        </td>` : nothing}
                    <td>${charge.station}</td>
                    <td>${charge.evseId}</td>
                    <td><code>${charge.transactionId ?? ''}</code>${charge.paidBy === 'ticket' ? html` <span class="chip" title="Started with a charging ticket: its EMSP pays, by the charge detail record">ticket</span>` : nothing}</td>
                    <td>${charge.started ? formatTimestamp(charge.started) : ''}</td>
                    <td>${charge.energyKWh} kWh</td>
                    <td>${charge.costSoFar.toFixed(2)} ${charge.currency ?? ''}</td>
                    <td>${charge.tariffId === null ? html`<span class="muted">none of OCPI</span>` : html`<code title=${charge.tariffVersion ?? ''}>${charge.tariffId}</code>`}</td>
                    <td class="charge-changed">${charge.changes.length === 0 ? '' : html`<ul class="charge-changes">${charge.changes.map(one => change(one, charge.started))}</ul>`}</td>
                </tr>`;

        }


        function draw(): void {

            const charges = held!;

            render(content, html`

                ${mayChange ? nothing : html`<div class="notice">${mayButNot('look at the charges under way', 'give one another tariff')}</div>`}

                <div class="cards">

                    <section class="card wide" id="charges">

                        <h2><i class="fa-solid fa-bolt"></i> Paid for on the payment page</h2>

                        ${charges.charges.length === 0 ? html`<p class="hint">No charge paid for on the payment page runs now.</p>` : html`
                            <div class="table-scroll">
                                <table class="records">
                                    <thead><tr>${mayChange ? html`<th>Another tariff</th>` : nothing}<th>Station</th><th>EVSE</th><th>Transaction</th><th>Started</th><th>Energy</th><th>So far</th><th>Tariff</th><th>Changed</th></tr></thead>
                                    <tbody>${repeat(charges.charges, charge => `${charge.station}/${charge.transactionId ?? charge.evseId}`, chargeRow)}</tbody>
                                </table>
                            </div>`}

                        <p class="hint">
                            The station has its meter sign a reading at once; the new tariff holds from that reading.
                            Where the meter signs none, the energy around the change is billed at the lower price, a billing
                            error the log says. A cheaper tariff of the EVSE is given by itself; a dearer one only here.
                        </p>

                        <p>
                            <span id="charges-note"  class="form-notice" role="status"></span>
                            <span id="charges-error" class="form-error"  role="alert"></span>
                        </p>

                    </section>

                </div>

            `);

        }


        function say(note: string, problem = ''): void {
            const noted  = content.querySelector<HTMLElement>('#charges-note');
            const error  = content.querySelector<HTMLElement>('#charges-error');
            if (noted)  noted.textContent = note;
            if (error)  error.textContent = problem;
        }

        async function changeTariff(charge: ChargeUnderWay, event: Event): Promise<void> {

            const row       = (event.currentTarget as HTMLElement).closest('tr');
            const tariffId  = row?.querySelector<HTMLSelectElement>('.charge-tariff')?.value ?? '';
            const tariff    = held?.tariffs.find(one => one.id === tariffId);

            if (!tariff)
                return;

            if (!window.confirm(`Give the charge at the EVSE ${charge.evseId} of '${charge.station}' the tariff '${tariff.id}' (${tariff.prices})?\n\n` +
                                'It holds from the reading the station has its meter sign now, until the charge ends.'))
                return;

            asking = true;
            draw();
            say(`Asking '${charge.station}' to take the tariff '${tariff.id}' ...`);

            try
            {

                const outcome = await api.transactions.changeTariff(charge, tariff.id);
                if (cancelled)
                    return;

                asking = false;
                await load();
                say(outcome.description);

            }
            catch (problem)
            {
                if (cancelled)
                    return;
                asking = false;
                await load();
                say('', errorMessage(problem));
            }

        }


        async function load(): Promise<void> {

            try
            {
                const loaded = await api.transactions.get();
                if (cancelled)
                    return;
                held = loaded;
                draw();
            }
            catch (problem)
            {
                if (!cancelled)
                    render(content, html`<div class="error-box">The charges under way could not be loaded: ${errorMessage(problem)}</div>`);
            }

        }

        void load();

        return () => { cancelled = true; };

    }

};
