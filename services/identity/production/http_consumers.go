package production

import "net/http"

// productionConsumers is an internal composition, not a deployment switch.
// The current sealed bundle and runtime still admit Bridge Squad only.
// All browser session mutations share one authority, throttle and KDF budget.
type productionConsumers struct {
 bridge, chronicles *ProductionBrowserHandler
}

func newProductionConsumers(accounts *AccountAuthority,bridge,chronicles *ProductionAppTokens,bridgeProof,chroniclesProof string)(*productionConsumers,error){
 b,err:=NewProductionBrowserHandler(accounts,bridge,bridgeProof)
 if err!=nil{return nil,err}
 c,err:=newChroniclesProductionBrowserHandler(accounts,chronicles,chroniclesProof,bridgeProof)
 if err!=nil{return nil,err}
 return composeProductionConsumers(b,c)
}

func composeProductionConsumers(b,c *ProductionBrowserHandler)(*productionConsumers,error){
 if b==nil || c==nil || b==c || b.scope!=bridgeBrowserScope() ||
  c.scope!=chroniclesBrowserScope() || b.kdf==nil ||
  b.accounts==nil || c.accounts==nil || b.tokens==nil || c.tokens==nil ||
  b.freshness==nil || c.freshness==nil{
  return nil,ErrAccountDenied
 }
 // Construction occurs before serving requests. Never reconfigure in flight.
 b.sharedLimits=&b.limits
 c.sharedLimits=&b.limits
 c.kdf=b.kdf
 return &productionConsumers{bridge:b,chronicles:c},nil
}

func (h *productionConsumers) ServeHTTP(w http.ResponseWriter,r *http.Request){
 if h==nil || h.bridge==nil || h.chronicles==nil{
  productionHeaders(w);productionFailure(w,http.StatusServiceUnavailable);return
 }
 if r==nil || r.TLS==nil || r.Host!=Host{
  productionHeaders(w);productionFailure(w,http.StatusForbidden);return
 }
 // Route selectors are fixed product origins / exact paths, not a browser-
 // supplied audience, arbitrary return URL or forwarded host. The selected
 // handler repeats TLS, origin, request body and service-proof validation.
 switch r.URL.Path{
 case "/login",browserLogoutPagePath:
  if r.URL.RawQuery=="app=chronicles"{h.chronicles.ServeHTTP(w,r);return}
 case browserTokenPath:
  origins:=r.Header.Values("Origin")
  if len(origins)==1 && origins[0]==chroniclesOrigin{
   h.chronicles.ServeHTTP(w,r);return
  }
 case chroniclesFreshnessPath:
  h.chronicles.ServeHTTP(w,r);return
 }
 // Same-origin login/logout, shared static assets and issuer JWKS have one
 // canonical handler. Unknown selectors are rejected by its existing checks.
 h.bridge.ServeHTTP(w,r)
}
