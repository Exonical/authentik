import "#components/ak-switch-input";
import "#components/ak-text-input";
import "#elements/ak-array-input";
import "#elements/forms/FormGroup";
import "#elements/forms/HorizontalFormElement";
import "#elements/utils/TimeDeltaHelp";
import { AKCertificateSearch } from "#admin/common/AKCertificateSearch";
import {
    AKAuthenticationFlowField,
    AKAuthorizationFlowField,
} from "#admin/providers/components/flow-fields";

import { CurrentBrand, KerberosProvider, ValidationError } from "@goauthentik/api";

import { msg } from "@lit/localize";
import { html } from "lit";
import { ifDefined } from "lit/directives/if-defined.js";

export const ENCTYPE_OPTIONS = [
    [17, "aes128-cts-hmac-sha1-96"],
    [18, "aes256-cts-hmac-sha1-96"],
    [19, "aes128-cts-hmac-sha256-128"],
    [20, "aes256-cts-hmac-sha384-192"],
] as const;

export function enctypeName(enctype: number): string {
    return ENCTYPE_OPTIONS.find(([value]) => value === enctype)?.[1] ?? String(enctype);
}

export function principalUsernameAttributeName(value?: string): string {
    switch (value) {
        case "email":
            return msg("Email", { id: "kerberos.principal-username-attribute.email" });
        case "upn":
            return msg("UPN", { id: "kerberos.principal-username-attribute.upn" });
        default:
            return msg("Username", { id: "kerberos.principal-username-attribute.username" });
    }
}

export function forwardArrayItemChange(event: Event) {
    const host = event.currentTarget as HTMLElement;

    if (event.target === host) return;

    event.stopPropagation();
    host.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
}

export interface KerberosProviderFormProps {
    provider?: Partial<KerberosProvider> | null;
    errors?: ValidationError | null;
    brand?: CurrentBrand | null;
}

export function renderForm({ provider, errors, brand }: KerberosProviderFormProps) {
    provider ||= {};
    errors ||= {};
    const allowedEnctypes = provider.allowedEnctypes ?? [18, 20];

    return html`
        <ak-text-input
            name="name"
            value=${ifDefined(provider.name)}
            label=${msg("Provider Name", { id: "kerberos.provider-name.label" })}
            placeholder=${msg("Type a provider name...", {
                id: "kerberos.provider-name.placeholder",
            })}
            .errorMessages=${errors?.name}
            required
        ></ak-text-input>

        <ak-form-group open label=${msg("Flow settings", { id: "kerberos.flow-settings.label" })}>
            <div class="pf-c-form">
                ${AKAuthenticationFlowField({
                    label: msg("Authentication flow", {
                        id: "kerberos.authentication-flow.search-label",
                    }),
                    placeholder: msg("Select an authentication flow...", {
                        id: "kerberos.authentication-flow.placeholder",
                    }),
                    value: provider.authenticationFlow,
                    defaultFlowSlug: brand?.flowAuthentication,
                    required: true,
                    errors: errors.authenticationFlow,
                })}
                <ak-form-element-horizontal
                    label=${msg("PKINIT authentication indicators", {
                        id: "kerberos.pkinit-indicators.label",
                    })}
                    name="pkinitIndicators"
                >
                    <ak-array-input
                        name="pkinit-indicator"
                        .items=${provider.pkinitIndicators ?? []}
                        .newItem=${() => ""}
                        .row=${(indicator: string) => html`
                            <ak-text-input
                                name="indicator"
                                .value=${indicator}
                                @change=${forwardArrayItemChange}
                                placeholder=${msg("indicator", {
                                    id: "kerberos.pkinit-indicators.placeholder",
                                })}
                                input-hint="code"
                            ></ak-text-input>
                        `}
                    ></ak-array-input>
                    <p class="pf-c-form__helper-text">
                        ${msg("Authentication indicators asserted after successful PKINIT.", {
                            id: "kerberos.pkinit-indicators.help",
                        })}
                    </p>
                </ak-form-element-horizontal>
                <ak-form-element-horizontal
                    label=${msg("SPAKE authentication indicators", {
                        id: "kerberos.spake-indicators.label",
                    })}
                    name="spakeIndicators"
                >
                    <ak-array-input
                        name="spake-indicator"
                        .items=${provider.spakeIndicators ?? []}
                        .newItem=${() => ""}
                        .row=${(indicator: string) => html`
                            <ak-text-input
                                name="indicator"
                                .value=${indicator}
                                @change=${forwardArrayItemChange}
                                placeholder=${msg("indicator", {
                                    id: "kerberos.spake-indicators.placeholder",
                                })}
                                input-hint="code"
                            ></ak-text-input>
                        `}
                    ></ak-array-input>
                    <p class="pf-c-form__helper-text">
                        ${msg("Indicators asserted after SPAKE preauthentication.", {
                            id: "kerberos.spake-indicators.help",
                        })}
                    </p>
                </ak-form-element-horizontal>
                <ak-text-input
                    label=${msg("Encrypted-challenge indicator", {
                        id: "kerberos.encrypted-challenge-indicator.label",
                    })}
                    name="encryptedChallengeIndicator"
                    value="${provider.encryptedChallengeIndicator ?? ""}"
                    input-hint="code"
                    placeholder=${msg("indicator", {
                        id: "kerberos.encrypted-challenge-indicator.placeholder",
                    })}
                    help=${msg(
                        "Indicator asserted after FAST encrypted-challenge preauthentication.",
                        { id: "kerberos.encrypted-challenge-indicator.help" },
                    )}
                ></ak-text-input>
                ${AKAuthorizationFlowField({
                    label: msg("Authorization flow", {
                        id: "kerberos.authorization-flow.search-label",
                    }),
                    placeholder: msg("Select an authorization flow...", {
                        id: "kerberos.authorization-flow.placeholder",
                    }),
                    value: provider.authorizationFlow,
                    required: true,
                    errors: errors.authorizationFlow,
                })}
            </div>
        </ak-form-group>

        <ak-text-input
            name="realmName"
            value=${ifDefined(provider.realmName)}
            label=${msg("Realm", { id: "kerberos.realm-name.label" })}
            placeholder=${msg("EXAMPLE.COM", { id: "kerberos.realm-name.placeholder" })}
            .errorMessages=${errors?.realmName}
            input-hint="code"
            required
        ></ak-text-input>

        <ak-text-input
            name="defaultDomain"
            value=${ifDefined(provider.defaultDomain)}
            label=${msg("Default domain", { id: "kerberos.default-domain.label" })}
            placeholder=${msg("example.com", { id: "kerberos.default-domain.placeholder" })}
            .errorMessages=${errors.defaultDomain}
            input-hint="code"
        ></ak-text-input>

        <ak-form-group
            open
            label=${msg("Ticket settings", { id: "kerberos.ticket-settings.label" })}
        >
            <div class="pf-c-form">
                <ak-form-element-horizontal
                    label=${msg("Maximum ticket lifetime", {
                        id: "kerberos.ticket-lifetime.label",
                    })}
                    name="maximumTicketLifetime"
                    .errorMessages=${errors?.maximumTicketLifetime}
                    required
                >
                    <input
                        class="pf-c-form-control pf-m-monospace"
                        name="maximumTicketLifetime"
                        value=${provider.maximumTicketLifetime ?? "hours=10"}
                        autocomplete="off"
                        spellcheck="false"
                        required
                    />
                    <p class="pf-c-form__helper-text">
                        ${msg("Maximum lifetime of an issued ticket.", {
                            id: "kerberos.ticket-lifetime.help",
                        })}
                    </p>
                    <ak-utils-time-delta-help></ak-utils-time-delta-help>
                </ak-form-element-horizontal>

                <ak-form-element-horizontal
                    label=${msg("Maximum ticket renew lifetime", {
                        id: "kerberos.ticket-renew-lifetime.label",
                    })}
                    name="maximumTicketRenewLifetime"
                    .errorMessages=${errors?.maximumTicketRenewLifetime}
                    required
                >
                    <input
                        class="pf-c-form-control pf-m-monospace"
                        name="maximumTicketRenewLifetime"
                        value=${provider.maximumTicketRenewLifetime ?? "days=7"}
                        autocomplete="off"
                        spellcheck="false"
                        required
                    />
                    <p class="pf-c-form__helper-text">
                        ${msg("Maximum lifetime for ticket renewal.", {
                            id: "kerberos.ticket-renew-lifetime.help",
                        })}
                    </p>
                    <ak-utils-time-delta-help></ak-utils-time-delta-help>
                </ak-form-element-horizontal>
                <ak-form-element-horizontal
                    label=${msg("Default ticket lifetime", {
                        id: "kerberos.default-ticket-lifetime.label",
                    })}
                    name="defaultTicketLifetime"
                    .errorMessages=${errors.defaultTicketLifetime}
                    required
                >
                    <input
                        class="pf-c-form-control pf-m-monospace"
                        name="defaultTicketLifetime"
                        value=${provider.defaultTicketLifetime ?? "hours=10"}
                        autocomplete="off"
                        spellcheck="false"
                        required
                    />
                    <p class="pf-c-form__helper-text">
                        ${msg("Default lifetime when a client does not request one.", {
                            id: "kerberos.default-ticket-lifetime.help",
                        })}
                    </p>
                    <ak-utils-time-delta-help></ak-utils-time-delta-help>
                </ak-form-element-horizontal>
                <ak-form-element-horizontal
                    label=${msg("Default ticket renew lifetime", {
                        id: "kerberos.default-ticket-renew-lifetime.label",
                    })}
                    name="defaultTicketRenewLifetime"
                    .errorMessages=${errors.defaultTicketRenewLifetime}
                    required
                >
                    <input
                        class="pf-c-form-control pf-m-monospace"
                        name="defaultTicketRenewLifetime"
                        value=${provider.defaultTicketRenewLifetime ?? "days=7"}
                        autocomplete="off"
                        spellcheck="false"
                        required
                    />
                    <p class="pf-c-form__helper-text">
                        ${msg("Default lifetime for ticket renewal.", {
                            id: "kerberos.default-ticket-renew-lifetime.help",
                        })}
                    </p>
                    <ak-utils-time-delta-help></ak-utils-time-delta-help>
                </ak-form-element-horizontal>
            </div>
        </ak-form-group>

        <ak-form-element-horizontal
            label=${msg("Allowed encryption types", { id: "kerberos.allowed-enctypes.label" })}
            name="allowedEnctypes"
            .errorMessages=${errors?.allowedEnctypes}
            required
        >
            <select class="pf-c-form-control" name="allowedEnctypes" multiple required>
                ${ENCTYPE_OPTIONS.map(
                    ([value, label]) => html`
                        <option value=${value} ?selected=${allowedEnctypes.includes(value)}>
                            ${label}
                        </option>
                    `,
                )}
            </select>
            <p class="pf-c-form__helper-text">
                ${msg("Encryption types accepted by the KDC.", {
                    id: "kerberos.allowed-enctypes.help",
                })}
            </p>
        </ak-form-element-horizontal>

        <ak-form-group
            open
            label=${msg("Network settings", { id: "kerberos.network-settings.label" })}
        >
            <div class="pf-c-form">
                <ak-switch-input
                    name="udpEnabled"
                    label=${msg("UDP enabled", { id: "kerberos.udp-enabled.label" })}
                    ?checked=${provider.udpEnabled ?? true}
                ></ak-switch-input>
                <ak-switch-input
                    name="tcpEnabled"
                    label=${msg("TCP enabled", { id: "kerberos.tcp-enabled.label" })}
                    ?checked=${provider.tcpEnabled ?? true}
                ></ak-switch-input>
                <ak-switch-input
                    name="kpasswdEnabled"
                    label=${msg("Password changes enabled", {
                        id: "kerberos.kpasswd-enabled.label",
                    })}
                    ?checked=${provider.kpasswdEnabled ?? true}
                ></ak-switch-input>
                <ak-switch-input
                    name="kkdcpEnabled"
                    label=${msg("KDC Proxy enabled", {
                        id: "kerberos.kkdcp.enabled.label",
                    })}
                    ?checked=${provider.kkdcpEnabled ?? false}
                ></ak-switch-input>
                <ak-form-element-horizontal
                    label=${msg("Maximum UDP workers", {
                        id: "kerberos.max-udp-workers.label",
                    })}
                    name="maxUdpWorkers"
                    .errorMessages=${errors?.maxUdpWorkers}
                >
                    <ak-text-input
                        name="maxUdpWorkers"
                        value="${provider.maxUdpWorkers ?? 0}"
                        type="number"
                        min="0"
                    ></ak-text-input>
                    <p class="pf-c-form__helper-text">
                        ${msg(
                            "Concurrent UDP request handlers; 0 uses the built-in default of 1024.",
                            {
                                id: "kerberos.max-udp-workers.help",
                            },
                        )}
                    </p>
                </ak-form-element-horizontal>
                <ak-form-element-horizontal
                    label=${msg("Maximum TCP connections", {
                        id: "kerberos.max-tcp-connections.label",
                    })}
                    name="maxTcpConnections"
                    .errorMessages=${errors?.maxTcpConnections}
                >
                    <ak-text-input
                        name="maxTcpConnections"
                        value="${provider.maxTcpConnections ?? 0}"
                        type="number"
                        min="0"
                    ></ak-text-input>
                    <p class="pf-c-form__helper-text">
                        ${msg(
                            "Concurrent KDC TCP connections; 0 uses the built-in default of 45.",
                            {
                                id: "kerberos.max-tcp-connections.help",
                            },
                        )}
                    </p>
                </ak-form-element-horizontal>
                <ak-form-element-horizontal
                    label=${msg("TCP idle timeout", {
                        id: "kerberos.tcp-idle-timeout.label",
                    })}
                    name="tcpIdleTimeout"
                    .errorMessages=${errors?.tcpIdleTimeout}
                >
                    <ak-text-input
                        name="tcpIdleTimeout"
                        value="${provider.tcpIdleTimeout ?? 0}"
                        type="number"
                        min="0"
                    ></ak-text-input>
                    <p class="pf-c-form__helper-text">
                        ${msg(
                            "TCP read/write timeout in seconds; 0 uses the built-in default of 60 seconds.",
                            {
                                id: "kerberos.tcp-idle-timeout.help",
                            },
                        )}
                    </p>
                </ak-form-element-horizontal>
                <ak-form-element-horizontal
                    label=${msg("Maximum UDP reply size", {
                        id: "kerberos.max-datagram-reply-size.label",
                    })}
                    name="maxDatagramReplySize"
                    .errorMessages=${errors?.maxDatagramReplySize}
                >
                    <ak-text-input
                        name="maxDatagramReplySize"
                        value="${provider.maxDatagramReplySize ?? 0}"
                        type="number"
                        min="0"
                    ></ak-text-input>
                    <p class="pf-c-form__helper-text">
                        ${msg(
                            "UDP reply size in bytes; 0 uses the built-in default of 65536 bytes.",
                            {
                                id: "kerberos.max-datagram-reply-size.help",
                            },
                        )}
                    </p>
                </ak-form-element-horizontal>
            </div>
        </ak-form-group>

        <ak-form-group open label=${msg("Incremental propagation", { id: "kerberos.iprop.label" })}>
            <div class="pf-c-form">
                <ak-switch-input
                    name="ipropEnabled"
                    label=${msg("Enable MIT incremental propagation", {
                        id: "kerberos.iprop-enabled.label",
                    })}
                    ?checked=${provider.ipropEnabled ?? false}
                ></ak-switch-input>
                <ak-text-input
                    name="ipropSpn"
                    value=${ifDefined(provider.ipropSpn)}
                    label=${msg("Kiprop service principal", {
                        id: "kerberos.iprop-spn.label",
                    })}
                    placeholder="kiprop/kdc.example.com"
                    input-hint="code"
                    .errorMessages=${errors?.ipropSpn}
                ></ak-text-input>
                <ak-form-element-horizontal
                    label=${msg("Allowed replicas", { id: "kerberos.iprop-allowed-replicas.label" })}
                    name="ipropAllowedReplicas"
                    .errorMessages=${errors?.ipropAllowedReplicas}
                >
                    <ak-array-input
                        name="iprop-replica"
                        .items=${provider.ipropAllowedReplicas ?? []}
                        .newItem=${() => ""}
                        .row=${(replica: string) => html`
                            <ak-text-input
                                name="replica"
                                .value=${replica}
                                @change=${forwardArrayItemChange}
                                placeholder="host/replica.example.com"
                                input-hint="code"
                            ></ak-text-input>
                        `}
                    ></ak-array-input>
                    <p class="pf-c-form__helper-text">
                        ${msg("An empty list denies all replicas. Realm suffixes are optional.", {
                            id: "kerberos.iprop-allowed-replicas.help",
                        })}
                    </p>
                </ak-form-element-horizontal>
                <ak-text-input
                    name="ipropUlogSize"
                    value="${provider.ipropUlogSize ?? 1000}"
                    label=${msg("Update log size", { id: "kerberos.iprop-ulog-size.label" })}
                    type="number"
                    min="0"
                    .errorMessages=${errors?.ipropUlogSize}
                ></ak-text-input>
            </div>
        </ak-form-group>

        <ak-switch-input
            name="traceEnabled"
            label=${msg("Enable KRB5_TRACE-style KDC logging", {
                id: "kerberos.trace-enabled.label",
            })}
            ?checked=${provider.traceEnabled ?? false}
        ></ak-switch-input>

        <ak-form-group open label=${msg("MIT replica propagation", { id: "kerberos.kprop.label" })}>
            <div class="pf-c-form">
                <ak-switch-input
                    name="kpropEnabled"
                    label=${msg("Enable MIT replica propagation", {
                        id: "kerberos.kprop-enabled.label",
                    })}
                    ?checked=${provider.kpropEnabled ?? false}
                ></ak-switch-input>
                <ak-form-element-horizontal
                    label=${msg("Replica targets", { id: "kerberos.kprop-targets.label" })}
                    name="kpropTargets"
                    .errorMessages=${errors?.kpropTargets}
                >
                    <ak-array-input
                        name="kprop-target"
                        .items=${provider.kpropTargets ?? []}
                        .newItem=${() => ""}
                        .row=${(target: string) => html`
                            <ak-text-input
                                name="target"
                                .value=${target}
                                @change=${forwardArrayItemChange}
                                placeholder="kdc.example.com:754"
                                input-hint="code"
                            ></ak-text-input>
                        `}
                    ></ak-array-input>
                    <p class="pf-c-form__helper-text">
                        ${msg("Replica hosts in host[:port] form. The default port is 754.", {
                            id: "kerberos.kprop-targets.help",
                        })}
                    </p>
                </ak-form-element-horizontal>
                <ak-text-input
                    name="kpropClientSpn"
                    value=${ifDefined(provider.kpropClientSpn)}
                    label=${msg("Kprop client SPN", { id: "kerberos.kprop-client-spn.label" })}
                    placeholder="host/authentik.example.com"
                    input-hint="code"
                    .errorMessages=${errors?.kpropClientSpn}
                ></ak-text-input>
                <ak-text-input
                    name="kpropMasterPassword"
                    label=${msg("MIT database master password", {
                        id: "kerberos.kprop-master-password.label",
                    })}
                    type="password"
                    .errorMessages=${errors?.kpropMasterPassword}
                ></ak-text-input>
                <ak-text-input
                    name="kpropInterval"
                    value="${provider.kpropInterval ?? 300}"
                    label=${msg("Propagation interval", {
                        id: "kerberos.kprop-interval.label",
                    })}
                    type="number"
                    min="1"
                    .errorMessages=${errors?.kpropInterval}
                ></ak-text-input>
            </div>
        </ak-form-group>

        <ak-form-group
            open
            label=${msg("Kadmin settings", { id: "kerberos.kadmin-settings.label" })}
        >
            <div class="pf-c-form">
                <ak-switch-input
                    name="kadminEnabled"
                    label=${msg("Enable Kerberos administration", {
                        id: "kerberos.kadmin-enabled.label",
                    })}
                    ?checked=${provider.kadminEnabled ?? false}
                ></ak-switch-input>
                <ak-form-element-horizontal
                    label=${msg("Kadmin ACL", { id: "kerberos.kadmin-acl.label" })}
                    name="kadminAcl"
                    .errorMessages=${errors?.kadminAcl}
                >
                    <ak-array-input
                        name="kadmin-acl-entry"
                        .items=${provider.kadminAcl ?? []}
                        .newItem=${() => ""}
                        .row=${(entry: string) => html`
                            <ak-text-input
                                name="entry"
                                .value=${entry}
                                @change=${forwardArrayItemChange}
                                placeholder="admin *"
                                input-hint="code"
                            ></ak-text-input>
                        `}
                    ></ak-array-input>
                    <p class="pf-c-form__helper-text">
                        ${msg("MIT kadm5.acl entries controlling administrative access.", {
                            id: "kerberos.kadmin-acl.help",
                        })}
                    </p>
                </ak-form-element-horizontal>
            </div>
        </ak-form-group>

        <ak-form-group
            open
            label=${msg("Policy settings", { id: "kerberos.policy-settings.label" })}
        >
            <div class="pf-c-form">
                <ak-switch-input
                    name="requirePreauthentication"
                    label=${msg("Require preauthentication", {
                        id: "kerberos.require-preauthentication.label",
                    })}
                    ?checked=${provider.requirePreauthentication ?? true}
                ></ak-switch-input>
                <ak-switch-input
                    name="spakeEnabled"
                    label=${msg("SPAKE preauthentication enabled", {
                        id: "kerberos.spake.enabled.label",
                    })}
                    ?checked=${provider.spakeEnabled ?? false}
                ></ak-switch-input>
                <ak-switch-input
                    name="pkinitRequireFreshness"
                    label=${msg("Require PKINIT freshness", {
                        id: "kerberos.pkinit.freshness.label",
                    })}
                    ?checked=${provider.pkinitRequireFreshness ?? false}
                ></ak-switch-input>
                <ak-switch-input
                    name="anonymousPkinitEnabled"
                    label=${msg("Anonymous PKINIT enabled", {
                        id: "kerberos.anonymous-pkinit.enabled.label",
                    })}
                    ?checked=${provider.anonymousPkinitEnabled ?? false}
                ></ak-switch-input>
                <ak-switch-input
                    name="otpEnabled"
                    label=${msg("OTP preauthentication enabled", {
                        id: "kerberos.otp.enabled.label",
                    })}
                    ?checked=${provider.otpEnabled ?? false}
                ></ak-switch-input>
                <ak-form-element-horizontal
                    label=${msg("OTP authentication indicators", {
                        id: "kerberos.otp-indicators.label",
                    })}
                    name="otpIndicators"
                >
                    <ak-array-input
                        name="otp-indicator"
                        .items=${provider.otpIndicators ?? []}
                        .newItem=${() => ""}
                        .row=${(indicator: string) => html`
                            <ak-text-input
                                name="indicator"
                                .value=${indicator}
                                @change=${forwardArrayItemChange}
                                placeholder=${msg("indicator", {
                                    id: "kerberos.otp-indicators.placeholder",
                                })}
                                input-hint="code"
                            ></ak-text-input>
                        `}
                    ></ak-array-input>
                    <p class="pf-c-form__helper-text">
                        ${msg(
                            "Authentication indicators asserted after successful OTP preauthentication.",
                            {
                                id: "kerberos.otp-indicators.help",
                            },
                        )}
                    </p>
                </ak-form-element-horizontal>
                <ak-switch-input
                    name="pacEnabled"
                    label=${msg("Include MS-PAC in tickets", {
                        id: "kerberos.pac.enabled.label",
                    })}
                    ?checked=${provider.pacEnabled ?? false}
                ></ak-switch-input>
                <ak-form-element-horizontal
                    label=${msg("Realm SID", { id: "kerberos.pac.realm-sid.label" })}
                    name="realmSid"
                    .errorMessages=${errors.realmSid}
                >
                    <ak-text-input
                        name="realmSid"
                        value=${ifDefined(provider.realmSid)}
                        placeholder="S-1-5-21-1-2-3"
                        input-hint="code"
                    ></ak-text-input>
                    <p class="pf-c-form__helper-text">
                        ${msg(
                            "Domain SID used to construct PAC identities; generated when blank and PAC is enabled.",
                            {
                                id: "kerberos.pac.realm-sid.description",
                            },
                        )}
                    </p>
                </ak-form-element-horizontal>
                <ak-switch-input
                    name="forwardable"
                    label=${msg("Forwardable", { id: "kerberos.forwardable.label" })}
                    ?checked=${provider.forwardable ?? true}
                ></ak-switch-input>
                <ak-switch-input
                    name="renewable"
                    label=${msg("Renewable", { id: "kerberos.renewable.label" })}
                    ?checked=${provider.renewable ?? true}
                ></ak-switch-input>
                <ak-switch-input
                    name="proxiable"
                    label=${msg("Proxiable", { id: "kerberos.proxiable.label" })}
                    ?checked=${provider.proxiable ?? false}
                ></ak-switch-input>
                <ak-switch-input
                    name="kdcAuditEnabled"
                    label=${msg("KDC audit events enabled", {
                        id: "kerberos.kdc-audit-enabled.label",
                    })}
                    ?checked=${provider.kdcAuditEnabled ?? false}
                ></ak-switch-input>
            </div>
        </ak-form-group>

        <ak-form-group
            open
            label=${msg("Principal mapping", { id: "kerberos.principal-mapping.label" })}
        >
            <div class="pf-c-form">
                <ak-form-element-horizontal
                    label=${msg("Principal username attribute", {
                        id: "kerberos.principal-username-attribute.label",
                    })}
                    name="principalUsernameAttribute"
                    .errorMessages=${errors.principalUsernameAttribute}
                    required
                >
                    <select class="pf-c-form-control" name="principalUsernameAttribute" required>
                        <option
                            value="username"
                            ?selected=${
                                (provider.principalUsernameAttribute ?? "username") === "username"
                            }
                        >
                            ${msg("Username", {
                                id: "kerberos.principal-username-attribute.username",
                            })}
                        </option>
                        <option
                            value="email"
                            ?selected=${provider.principalUsernameAttribute === "email"}
                        >
                            ${msg("Email", { id: "kerberos.principal-username-attribute.email" })}
                        </option>
                        <option
                            value="upn"
                            ?selected=${provider.principalUsernameAttribute === "upn"}
                        >
                            ${msg("UPN", { id: "kerberos.principal-username-attribute.upn" })}
                        </option>
                    </select>
                </ak-form-element-horizontal>
            </div>
        </ak-form-group>

        <ak-form-group open label=${msg("PKINIT", { id: "kerberos.pkinit.group.label" })}>
            <div class="pf-c-form">
                <ak-form-element-horizontal
                    label=${msg("KDC signing certificate", {
                        id: "kerberos.pkinit.kdc-certificate.label",
                    })}
                    name="pkinitCertificate"
                    .errorMessages=${errors.pkinitCertificate}
                >
                    ${AKCertificateSearch({
                        name: "pkinitCertificate",
                        label: msg("KDC signing certificate", {
                            id: "kerberos.pkinit.kdc-certificate.search-label",
                        }),
                        placeholder: msg("Select a certificate with a private key...", {
                            id: "kerberos.pkinit.kdc-certificate.placeholder",
                        }),
                        value: provider.pkinitCertificate,
                    })}
                    <p class="pf-c-form__helper-text">
                        ${msg("Certificate/key pair used to sign PKINIT replies.", {
                            id: "kerberos.pkinit.kdc-certificate.description",
                        })}
                    </p>
                </ak-form-element-horizontal>
                <ak-form-element-horizontal
                    label=${msg("Client CA certificate", {
                        id: "kerberos.pkinit.client-ca.label",
                    })}
                    name="pkinitClientCa"
                    .errorMessages=${errors.pkinitClientCa}
                >
                    ${AKCertificateSearch({
                        name: "pkinitClientCa",
                        label: msg("Client CA certificate", {
                            id: "kerberos.pkinit.client-ca.search-label",
                        }),
                        placeholder: msg("Select a CA certificate...", {
                            id: "kerberos.pkinit.client-ca.placeholder",
                        }),
                        value: provider.pkinitClientCa,
                        noKey: true,
                    })}
                    <p class="pf-c-form__helper-text">
                        ${msg("CA certificate used to validate PKINIT client certificates.", {
                            id: "kerberos.pkinit.client-ca.description",
                        })}
                    </p>
                </ak-form-element-horizontal>
                <ak-form-element-horizontal
                    label=${msg("KDC Proxy TLS certificate", {
                        id: "kerberos.kkdcp.certificate.label",
                    })}
                    name="kkdcpCertificate"
                    .errorMessages=${errors.kkdcpCertificate}
                >
                    ${AKCertificateSearch({
                        name: "kkdcpCertificate",
                        label: msg("KDC Proxy TLS certificate", {
                            id: "kerberos.kkdcp.certificate.search-label",
                        }),
                        placeholder: msg("Select a certificate with a private key...", {
                            id: "kerberos.kkdcp.certificate.placeholder",
                        }),
                        value: provider.kkdcpCertificate,
                    })}
                    <p class="pf-c-form__helper-text">
                        ${msg("Certificate/key pair used by the KDC Proxy HTTPS listener.", {
                            id: "kerberos.kkdcp.certificate.description",
                        })}
                    </p>
                </ak-form-element-horizontal>
            </div>
        </ak-form-group>
    `;
}
