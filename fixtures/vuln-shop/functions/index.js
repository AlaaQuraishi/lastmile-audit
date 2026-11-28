const { onCall } = require('firebase-functions/v2/https');
const admin = require('firebase-admin');
admin.initializeApp();

exports.addCredits = onCall(async (data) => {
  await admin.firestore().collection('wallets').doc(data.uid).update({ credits: data.amount });
  return { ok: true };
});
