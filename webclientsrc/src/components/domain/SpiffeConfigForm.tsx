// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>

import Input from '../ui/Input'
import FormSwitch from '../ui/FormSwitch'

interface SpiffeConfigFormProps {
  value: Record<string, string>
  onChange: (value: Record<string, string>) => void
}

export default function SpiffeConfigForm({ value, onChange }: SpiffeConfigFormProps) {
  function update(key: string, next: string) {
    onChange({ ...value, [key]: next })
  }

  function updateBoolean(key: string, next: boolean) {
    update(key, next ? 'true' : 'false')
  }

  return (
    <div className="flex flex-col gap-4">
      <Input
        label="Trust Domain"
        value={value.trustDomain ?? ''}
        onChange={(event) => update('trustDomain', event.target.value)}
        placeholder="spiffe://prod.example.org"
        helperText="Canonical lowercase SPIFFE trust domain; client subjects must belong to it"
        required
      />
      <Input
        label="Bundle Endpoint"
        value={value.bundleEndpoint ?? ''}
        onChange={(event) => update('bundleEndpoint', event.target.value)}
        placeholder="https://spire.example.org/bundle.json"
        helperText="HTTPS only, without userinfo, query parameters, or a fragment"
        required
      />
      <Input
        label="Allowed Clock Skew (seconds)"
        type="number"
        min={0}
        max={300}
        value={value.allowedClockSkew ?? ''}
        onChange={(event) => update('allowedClockSkew', event.target.value)}
        placeholder="0"
        helperText="Optional clock-skew allowance from 0 to 300 seconds"
      />
      <Input
        label="Maximum Assertion Lifetime (seconds)"
        type="number"
        min={1}
        value={value.federatedClientAssertionMaxExpiration ?? ''}
        onChange={(event) => update('federatedClientAssertionMaxExpiration', event.target.value)}
        placeholder="600"
        helperText="Optional positive lifetime; it must not exceed the server-wide limit"
      />
      <FormSwitch
        label="Keycloak Key Compatibility"
        checked={value.keycloakKeyCompatibility === 'true'}
        onChange={(checked) => updateBoolean('keycloakKeyCompatibility', checked)}
        helperText="Allow narrowly compatible Keycloak/OIDC JWK metadata instead of requiring jwt-svid use"
      />
      <FormSwitch
        label="Require Unique JTI"
        checked={value.requireUniqueJti === 'true'}
        onChange={(checked) => updateBoolean('requireUniqueJti', checked)}
        helperText="Require a jti and reject replay through the distributed replay cache"
      />
    </div>
  )
}
