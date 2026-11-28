const { onCall, HttpsError } = require('firebase-functions/v2/https');
const admin = require('firebase-admin');
admin.initializeApp();

exports.redeemCoupon = onCall(async (request) => {
  if (!request.auth) throw new HttpsError('unauthenticated', 'Sign in first');
  const uid = request.auth.uid;
  const code = String(request.data.code || '').slice(0, 32);
  await admin.firestore().runTransaction(async (tx) => {
    const ref = admin.firestore().collection('coupons').doc(code);
    const c = await tx.get(ref);
    if (!c.exists || c.data().used >= c.data().limit) throw new HttpsError('failed-precondition', 'Invalid coupon');
    tx.update(ref, { used: c.data().used + 1 });
    tx.create(ref.collection('redemptions').doc(uid), { at: Date.now() });
  });
  return { ok: true };
});
