export type KiroProfileRegion = 'us-east-1' | 'eu-central-1'

// The Identity Center region remains on the credentials for OIDC refresh.
// Requests using a profile must follow the region in that profile's ARN.
export function getKiroProfileRegion(authRegion?: string, profileArn?: string): KiroProfileRegion {
  const arnRegion = profileArn?.split(':')[3]
  if (arnRegion === 'us-east-1' || arnRegion === 'eu-central-1') return arnRegion
  return authRegion?.startsWith('eu-') ? 'eu-central-1' : 'us-east-1'
}

export function getKiroApiEndpoint(authRegion?: string, profileArn?: string): string {
  return `https://q.${getKiroProfileRegion(authRegion, profileArn)}.amazonaws.com`
}

export function getAccountProvider(provider?: string, idp?: string, authMethod?: string): string {
  return provider || idp || (authMethod === 'external_idp' ? 'Enterprise' : 'BuilderId')
}
