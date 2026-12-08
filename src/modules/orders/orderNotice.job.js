'use strict';

const { randomUUID } = require('crypto');
const { Order } = require('./order.model');
const { User } = require('../users/user.model');
const whatsapp = require('../whatsapp/whatsapp.service');

const titles = {
    CREATED: '📦 طلب شحن جديد', ACCEPTED: 'تم قبول طلب الشحن', WAITING: 'طلب الشحن قيد الانتظار',
    COMPLETED: 'تم الشحن', FAILED: 'تم رفض طلب الشحن', CANCELED: 'تم إلغاء طلب الشحن',
    PARTIAL: 'تم الشحن جزئيًا',
};
const terminal = new Set(['COMPLETED', 'FAILED', 'CANCELED', 'PARTIAL']);
const delay = 5 * 60000;
function nextNotice(order, now) {
    const sent = order.waDelivery.sent || [];
    if (!sent.includes('CREATED')) return 'CREATED';
    if (terminal.has(order.status)) return order.status;
    if (order.providerOrderId != null && !sent.includes('ACCEPTED')) return 'ACCEPTED';
    if (!sent.includes('WAITING') && (order.status === 'MANUAL_REVIEW' || now - order.createdAt >= delay)) return 'WAITING';
    return null;
}


function message(order, user, stage) {
    const clean = (v) => v == null || v === ''
        ? 'غير متاح'
        : String(v).replace(/[\r\n*_~`]/g, ' ').slice(0, 200);

    const date = (v) => v
        ? new Date(v).toLocaleString('ar-EG', {
            timeZone: 'Africa/Cairo'
        })
        : 'غير متاح';

    const headings = {
        CREATED: '🛒 طلب جديد',
        ACCEPTED: '📥 تم قبول الطلب',
        WAITING: '⏳ في انتظار التنفيذ',
        COMPLETED: '✅ تم التنفيذ بنجاح',
        FAILED: '❌ فشل التنفيذ',
        CANCELED: '🚫 تم إلغاء الطلب',
        PARTIAL: '⚠️ تنفيذ جزئي'
    };

    const statuses = {
        PENDING: 'قيد الانتظار',
        PROCESSING: 'جاري التنفيذ',
        COMPLETED: 'مكتمل',
        FAILED: 'فشل',
        CANCELED: 'ملغي',
        PARTIAL: 'تنفيذ جزئي',
        MANUAL_REVIEW: 'مراجعة الإدارة'
    };

    const ref = order.orderNumber || order._id;
    const currency = clean(order.currency);
    const line = '━━━━━━━━━━━━━━';

    const lines = [
        '*👑 MK STORE*',
        '*' + headings[stage] + '*',
        line,
        '*🧾 بيانات الطلب*',
        '🔖 رقم الطلب: ' + clean(ref),
        '📌 الحالة الحالية: ' +
            (statuses[order.status] || clean(order.status)),
        '📅 تاريخ الإنشاء: ' + date(order.createdAt),
        '🕒 وقت الإشعار: ' + date(new Date()),
        '',
        '*👤 بيانات العميل*',
        'الاسم: ' + clean(user?.name),
        'معرف العميل: ' + clean(order.userId),
        'البريد: ' + clean(user?.email),
        'الهاتف: ' + clean(user?.phone),
        '',
        '*📦 تفاصيل المنتج*',
        'المنتج: ' + clean(order.waDelivery?.product),
        'الكمية: ' + clean(order.quantity),
        'نوع التنفيذ: ' +
            (order.executionType === 'automatic'
                ? 'تلقائي' : 'يدوي')
    ];

    const inputs = order.customerInput?.values
        || order.customInputs || {};

    for (const [key, value] of Object.entries(inputs)) {
        if (
            /^(player_?id|user_?id|target_?id|target_?uid|uid|game_?id|server|region|zone_?id|account_?id)$/i.test(key)
            && ['string', 'number'].includes(typeof value)
        ) {
            lines.push(clean(key) + ': ' + clean(value));
        }
    }

    lines.push(
        '',
        '*💰 التفاصيل المالية*',
        'قيمة الطلب: ' + clean(order.chargedAmount)
            + ' ' + currency,
        'قيمة الطلب بالدولار: ' +
            clean(order.usdAmount) + ' USD',
        'السعر الأساسي للوحدة: ' +
            clean(order.basePriceSnapshot) + ' USD',
        'سعر بيع الوحدة: ' +
            clean(order.finalPriceCharged) + ' USD',
        'نسبة هامش السعر: ' +
            clean(order.markupPercentageSnapshot) + '%',
        'الربح المسجل عند الإنشاء: ' +
            clean(order.profitUsd) + ' USD',
        'سعر الصرف وقت الطلب: ' +
            clean(order.rateSnapshot),
        '',
        '*🏢 تفاصيل المورد*',
        'المورد: ' + clean(order.providerCode),
        'رقم طلب المورد: ' + clean(order.providerOrderId),
        'حالة المورد: ' + clean(order.providerStatus),
        'محاولات المتابعة: ' + clean(order.retryCount)
    );

    if (['FAILED', 'CANCELED', 'PARTIAL'].includes(stage)) {
        lines.push(
            '',
            '*⚠️ تفاصيل التنفيذ والاسترداد*',
            'السبب: ' + clean(order.rejectionReason),
            'الكمية المتبقية: ' + clean(order.remains),
            'تاريخ الاسترداد المسجل: ' +
                date(order.refundedAt)
        );
    }

    lines.push(
        line,
        '🔗 https://km-wiladmisr.com/admin',
        '*🛡️ MK STORE | الإدارة*'
    );

    return lines.join('\n');
}

async function deliverOne() {
    const now = new Date();
    const owner = randomUUID();
    const order = await Order.findOneAndUpdate({ 'waDelivery.nextAt': { $lte: now } }, {
        $set: { 'waDelivery.owner': owner, 'waDelivery.nextAt': new Date(+now + 120000) },
    }, { sort: { 'waDelivery.nextAt': 1 }, new: true, timestamps: false }).select('+waDelivery').lean();
    if (!order) return false;
    const filter = { _id: order._id, 'waDelivery.owner': owner };
    const stage = nextNotice(order, now);
    let nextAt = new Date(+now + 30000);
    const update = { $unset: { 'waDelivery.owner': '' } };
    try {
        if (stage) {
            const user = await User.findById(order.userId).select('name email phone').lean();
            await whatsapp.sendAdminNotification(message(order, user, stage));
            update.$addToSet = { 'waDelivery.sent': stage };
            nextAt = terminal.has(stage) ? null : new Date();
        }
    } catch (err) {
        console.warn('[WhatsApp orders] Delivery deferred:', order.orderNumber, err.message);
        nextAt = new Date(+now + 60000);
    }
    if (nextAt) update.$set = { 'waDelivery.nextAt': nextAt };
    else update.$unset['waDelivery.nextAt'] = '';
    await Order.updateOne(filter, update, { timestamps: false });
    return true;
}

function start() {
    let running = false;
    const timer = setInterval(async () => {
        if (running || !whatsapp.getStatus().isConnected) return;
        running = true;
        try {
            for (let i = 0; i < 60 && await deliverOne(); i++) { /* drain due orders */ }
        } catch (err) {
            console.error('[WhatsApp orders]', err.message);
        } finally { running = false; }
    }, 5000);
    timer.unref();
    return () => clearInterval(timer);
}

module.exports = { start, nextNotice, message };
