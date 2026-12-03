// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>

import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import ClientWizardForm from './ClientWizardForm'

vi.mock('../../api/hooks/useServerInfo', () => ({
  useServerInfo: () => ({
    data: {
      protocols: [
        { id: 'openid-connect', name: 'OpenID Connect', description: 'OIDC protocol' },
      ],
      client_authenticator_types: [
        {
          id: 'client-secret',
          name: 'Client Secret',
          description: 'Authenticate with client ID and secret',
        },
        {
          id: 'federated-jwt',
          name: 'Signed JWT — Federated (SPIFFE preview)',
          description: 'Externally issued JWT-SVID (SPIFFE preview)',
        },
      ],
    },
    isLoading: false,
  }),
}))

describe('ClientWizardForm SPIFFE policy', () => {
  it('excludes federated-jwt and directs administrators to the full edit page', () => {
    render(<ClientWizardForm onSubmit={vi.fn()} onCancel={vi.fn()} />)

    expect(screen.getByText(/Federated SPIFFE clients require provider and subject mappings/)).toBeInTheDocument()
    fireEvent.click(screen.getByLabelText('Client Authenticator'))
    expect(screen.queryByText('Signed JWT — Federated (SPIFFE preview)')).not.toBeInTheDocument()
    expect(screen.getByRole('option', { name: /Client Secret/ })).toBeInTheDocument()
  })
})
