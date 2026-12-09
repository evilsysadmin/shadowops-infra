package production

import (
 "bytes"
 "context"
 "encoding/base64"
 "encoding/json"
 "errors"
 "net/http"
 "net/http/httptest"
 "testing"
 "time"
)

func TestBrowserProductionMongoLoginTokenLogout(t *testing.T){
 accounts,signer,subject,_:=productionTokenFixture(t)
 h,err:=NewProductionBrowserHandler(accounts,signer,syntheticProof())
 if err!=nil{t.Fatal(err)}
 loginBody:=map[string]string{"username":"matthias","password":accountTestPass}
 data,_:=json.Marshal(loginBody)
 login:=requestBrowser(browserLoginPath,"POST",productionIssuer,string(data))
 w:=browserCall(h,login)
 if w.Code!=204||len(w.Result().Cookies())!=1{t.Fatalf("production login status %d",w.Code)}
 c:=w.Result().Cookies()[0]
 if !c.HttpOnly||!c.Secure||c.Name!=ProductionCookieName {t.Fatal("insecure browser session cookie")}
 tokenReq:=requestBrowser(browserTokenPath,"POST",Origin,"{}")
 tokenReq.AddCookie(c)
 reply:=browserCall(h,tokenReq)
 if reply.Code!=200 {t.Fatalf("production token exchange status %d",reply.Code)}
 var payload struct{Token string `json:"token"`}
 if json.Unmarshal(reply.Body.Bytes(),&payload)!=nil||payload.Token==""{t.Fatal("missing signed token")}
 claims,err:=signer.VerifySignature(payload.Token,time.Now().UTC())
 if err!=nil||claims.Sub!=subject||claims.Aud!=Audience||claims.Iss!=productionIssuer{
  t.Fatal("wrong account issuer or audience",err)
 }
 if _,err:=signer.Check(context.Background(),payload.Token);err!=nil{t.Fatal("freshness rejected valid session",err)}
 logout:=requestBrowser(browserLogoutPath,"POST",productionIssuer,"{}")
 logout.AddCookie(c)
 w=browserCall(h,logout)
 if w.Code!=204||len(w.Result().Cookies())!=1||w.Result().Cookies()[0].MaxAge!=-1{
  t.Fatal("logout did not clear authenticated browser session")
 }
 if _,err:=signer.Check(context.Background(),payload.Token);!errors.Is(err,ErrAccountDenied){
  t.Fatal("signed token survived session deletion",err)
 }
 replay:=requestBrowser(browserTokenPath,"POST",Origin,"{}")
 replay.AddCookie(c)
 if w:=browserCall(h,replay);w.Code!=401{t.Fatal("revoked cookie reused")}
}

func TestBrowserProductionConstructorRejectsMismatchedAuthorities(t *testing.T){
 accounts,tokens,_,_:=productionTokenFixture(t)
 if _,err:=NewProductionBrowserHandler(nil,tokens,syntheticProof());!errors.Is(err,ErrAccountDenied){t.Fatal("nil accounts")}
 if _,err:=NewProductionBrowserHandler(accounts,nil,syntheticProof());!errors.Is(err,ErrAccountDenied){t.Fatal("nil signer")}
 if _,err:=NewProductionBrowserHandler(accounts,tokens,"invalid");!errors.Is(err,ErrAccountDenied){t.Fatal("bad proof")}
 foreign:=*accounts
 if _,err:=NewProductionBrowserHandler(&foreign,tokens,syntheticProof());!errors.Is(err,ErrAccountDenied){
  t.Fatal("foreign signer and accounts mixed")
 }
}

func TestChroniclesBrowserMongoLoginTokenLogout(t *testing.T){
 accounts,bridge,subject,_:=productionTokenFixture(t)
 ctx:=context.Background()
 signer,err:=newProductionAppTokensForAudience(ctx,accounts,bytes.Repeat([]byte{0x55},32),chroniclesAudience)
 if err!=nil{t.Fatal(err)}
 proof:="soc1_"+base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x66},32))
 if _,err:=newChroniclesProductionBrowserHandler(accounts,bridge,proof,syntheticProof());!errors.Is(err,ErrAccountDenied){t.Fatal("wrong signer accepted")}
 h,err:=newChroniclesProductionBrowserHandler(accounts,signer,proof,syntheticProof())
 if err!=nil{t.Fatal(err)}
 data,_:=json.Marshal(map[string]string{"username":"matthias","password":accountTestPass})
 w:=browserCall(h,requestBrowser(browserLoginPath,"POST",productionIssuer,string(data)))
 if w.Code!=204||len(w.Result().Cookies())!=1{t.Fatal("Chronicles login failed")}
 cookie:=w.Result().Cookies()[0]
 req:=requestBrowser(browserTokenPath,"POST",chroniclesOrigin,"{}")
 req.AddCookie(cookie)
 reply:=browserCall(h,req)
 var payload struct{Token string `json:"token"`}
 if reply.Code!=200||json.Unmarshal(reply.Body.Bytes(),&payload)!=nil{t.Fatal("Chronicles token missing")}
 claims,err:=signer.VerifySignature(payload.Token,time.Now())
 if err!=nil||claims.Sub!=subject||claims.Aud!=chroniclesAudience{t.Fatal("incorrect Chronicles token")}
 if _,err:=bridge.VerifySignature(payload.Token,time.Now());!errors.Is(err,ErrAccountDenied){t.Fatal("Bridge accepted Chronicles token")}
 if _,err:=signer.Check(ctx,payload.Token);err!=nil{t.Fatal(err)}
 logout:=requestBrowser(browserLogoutPath,"POST",productionIssuer,"{}")
 logout.AddCookie(cookie)
 if w:=browserCall(h,logout);w.Code!=204{t.Fatal("Chronicles logout failed")}
 if _,err:=signer.Check(ctx,payload.Token);!errors.Is(err,ErrAccountDenied){t.Fatal("revoked Chronicles token accepted")}
}

func TestProductionConfiguredConsumersOptInAndSharedSession(t *testing.T){
 accounts,_,subject,_:=productionTokenFixture(t)
 ctx:=context.Background()
 seed:=bytes.Repeat([]byte{0x55},32)
 bridgeProof:=syntheticProof()
 chronProof:="soc1_"+base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x66},32))
 proofs:=map[string]string{Audience:bridgeProof}
 bridgeOnly,err:=newConfiguredProductionConsumers(ctx,accounts,seed,proofs)
 if err!=nil{t.Fatal(err)}
 call:=func(h http.Handler,r *http.Request)*httptest.ResponseRecorder{
  w:=httptest.NewRecorder();h.ServeHTTP(w,r);return w
 }
 if w:=call(bridgeOnly,requestBrowser("/login?app=chronicles","GET","",""));w.Code!=400{t.Fatal("implicit Chronicles activation")}
 proofs[chroniclesAudience]=chronProof
 both,err:=newConfiguredProductionConsumers(ctx,accounts,seed,proofs)
 if err!=nil{t.Fatal(err)}
 if w:=call(both,requestBrowser("/login?app=chronicles","GET","",""));w.Code!=200{t.Fatal("explicit Chronicles login absent")}
 data,_:=json.Marshal(map[string]string{"username":"matthias","password":accountTestPass})
 w:=call(both,requestBrowser(browserLoginPath,"POST",productionIssuer,string(data)))
 if w.Code!=204||len(w.Result().Cookies())!=1{t.Fatal("shared login failed")}
 cookie:=w.Result().Cookies()[0]
 handler:=both.(*productionConsumers)
 for _,tc:=range []struct{origin,audience string;tokens productionTokenIssuer}{
  {Origin,Audience,handler.bridge.tokens},{chroniclesOrigin,chroniclesAudience,handler.chronicles.tokens},
 }{
  r:=requestBrowser(browserTokenPath,"POST",tc.origin,"{}")
  r.AddCookie(cookie)
  reply:=call(both,r)
  var payload struct{Token string `json:"token"`}
  if reply.Code!=200||json.Unmarshal(reply.Body.Bytes(),&payload)!=nil{t.Fatal("token exchange failed")}
  signer:=tc.tokens.(*ProductionAppTokens)
  claims,err:=signer.VerifySignature(payload.Token,time.Now())
  if err!=nil||claims.Aud!=tc.audience||claims.Sub!=subject{t.Fatal("wrong scoped claims")}
 }
}
