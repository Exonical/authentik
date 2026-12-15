import "#admin/providers/kerberos/KerberosProviderViewPage";
import "#admin/providers/kerberos/RealmTrustForm";
import { EVENT_REFRESH } from "#common/constants";

import {
    ENCTYPE_OPTIONS,
    enctypeName,
    principalUsernameAttributeName,
    renderForm,
} from "#admin/providers/kerberos/KerberosProviderFormForm";
import type { KerberosProviderViewPage } from "#admin/providers/kerberos/KerberosProviderViewPage";
import type { RealmTrustForm } from "#admin/providers/kerberos/RealmTrustForm";

import { type KerberosProvider, ProvidersApi } from "@goauthentik/api";

import { afterEach, describe, expect, it, vi } from "vitest";

import { render } from "lit";

const baseProvider: KerberosProvider = {
    pk: 42,
    name: "Test Kerberos",
    authenticationFlow: "00000000-0000-0000-0000-000000000001",
    authorizationFlow: "00000000-0000-0000-0000-000000000002",
    invalidationFlow: null,
    propertyMappings: [],
    component: "ak-provider-kerberos-form",
    assignedApplicationSlug: "",
    assignedApplicationName: "",
    assignedBackchannelApplicationSlug: "",
    assignedBackchannelApplicationName: "",
    verboseName: "Kerberos Provider",
    verboseNamePlural: "Kerberos Providers",
    metaModelName: "authentik_providers_kerberos.kerberosprovider",
    realmName: "EXAMPLE.TEST",
    defaultDomain: "",
    allowedEnctypes: [18, 20],
    maximumTicketLifetime: "hours=10",
    maximumTicketRenewLifetime: "days=7",
    defaultTicketLifetime: "hours=10",
    defaultTicketRenewLifetime: "days=7",
    requirePreauthentication: true,
    udpEnabled: true,
    tcpEnabled: true,
    maxUdpWorkers: 4,
    maxTcpConnections: 256,
    tcpIdleTimeout: "seconds=30",
    maxDatagramReplySize: 1400,
    kpasswdEnabled: true,
    kkdcpEnabled: false,
    spakeEnabled: false,
    pkinitCertificate: null,
    pkinitClientCa: null,
    kkdcpCertificate: null,
    pkinitRequireFreshness: false,
    anonymousPkinitEnabled: false,
    pkinitIndicators: [],
    spakeIndicators: [],
    encryptedChallengeIndicator: "",
    otpEnabled: false,
    otpIndicators: [],
    forwardable: true,
    renewable: true,
    proxiable: false,
    pacEnabled: false,
    realmSid: "",
    aliasCanonicalization: false,
    principalUsernameAttribute: "username",
    kpropEnabled: false,
    kpropTargets: [],
    kpropInterval: "minutes=5",
    ipropEnabled: false,
    ipropSpn: "",
    ipropAllowedReplicas: [],
    ipropUlogSize: 1000,
    kadminEnabled: false,
    kadminAcl: [],
    traceEnabled: false,
    auditEventsEnabled: false,
} as unknown as KerberosProvider;

const mounted = new Set<HTMLElement>();

afterEach(() => {
    for (const element of mounted) element.remove();
    mounted.clear();
    vi.restoreAllMocks();
});

describe("Kerberos provider form helpers", () => {
    it("maps known encryption types to MIT names and falls back to string", () => {
        for (const [value, label] of ENCTYPE_OPTIONS) {
            expect(enctypeName(value)).toBe(label);
        }

        expect(enctypeName(999)).toBe("999");
    });

    it("formats principal username attribute labels", () => {
        expect(principalUsernameAttributeName("email")).toBe("Email");
        expect(principalUsernameAttributeName("upn")).toBe("UPN");
        expect(principalUsernameAttributeName("username")).toBe("Username");
        expect(principalUsernameAttributeName(undefined)).toBe("Username");
    });

    it("renders default allowed enctypes [18, 20] selected for a new provider", () => {
        const container = document.createElement("div");
        render(renderForm({ provider: {} }), container);

        const options = Array.from(
            container.querySelectorAll<HTMLOptionElement>('select[name="allowedEnctypes"] option'),
        );

        const selected = options.filter((el) => el.selected).map((el) => Number(el.value));

        expect(selected).toEqual([18, 20]);
    });
});

describe("KerberosProviderViewPage", () => {
    it("refetches and re-renders provider details when EVENT_REFRESH is dispatched", async () => {
        const updatedProvider: KerberosProvider = {
            ...baseProvider,
            defaultDomain: "updated.example.test",
            spakeEnabled: true,
        };

        const retrieveSpy = vi
            .spyOn(ProvidersApi.prototype, "providersKerberosRetrieve")
            .mockResolvedValueOnce(baseProvider)
            .mockResolvedValueOnce(updatedProvider);

        const page = document.createElement(
            "ak-provider-kerberos-view",
        ) as KerberosProviderViewPage;

        page.providerID = baseProvider.pk;
        document.body.appendChild(page);
        mounted.add(page);

        await vi.waitFor(() => {
            expect(page.provider?.realmName).toBe("EXAMPLE.TEST");
        });

        await page.updateComplete;

        expect(retrieveSpy).toHaveBeenCalledTimes(1);
        expect(page.provider?.defaultDomain).toBe("");
        expect(page.provider?.spakeEnabled).toBe(false);

        page.dispatchEvent(new CustomEvent(EVENT_REFRESH, { bubbles: true, composed: true }));

        await vi.waitFor(() => {
            expect(page.provider?.defaultDomain).toBe("updated.example.test");
            expect(page.provider?.spakeEnabled).toBe(true);
        });

        expect(retrieveSpy).toHaveBeenCalledTimes(2);
    });
});

describe("RealmTrustForm", () => {
    it("serializes edited capaths rows from ak-array-input", async () => {
        const form = document.createElement("ak-kerberos-realm-trust-form") as RealmTrustForm;
        form.viewportCheck = false;
        form.providerID = 42;
        document.body.appendChild(form);
        mounted.add(form);

        const arrayInput = await vi.waitFor(() => {
            const el = form.renderRoot.querySelector<
                HTMLElement & { items: string[]; toJSON(): string[] }
            >("ak-array-input");

            expect(el).not.toBeNull();

            return el!;
        });

        arrayInput.items = [""];
        await (arrayInput as unknown as { updateComplete: Promise<boolean> }).updateComplete;

        const textInput = arrayInput.renderRoot.querySelector<HTMLElement & { value: string }>(
            'ak-text-input[name="realm"]',
        )!;

        await (textInput as unknown as { updateComplete: Promise<boolean> }).updateComplete;

        const nativeInput = textInput.renderRoot.querySelector<HTMLInputElement>("input")!;
        nativeInput.value = "INTERMEDIATE.TEST";
        nativeInput.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
        nativeInput.dispatchEvent(new Event("change", { bubbles: true, composed: true }));

        await (arrayInput as unknown as { updateComplete: Promise<boolean> }).updateComplete;

        expect(arrayInput.toJSON()).toEqual(["INTERMEDIATE.TEST"]);
    });
});
