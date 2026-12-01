// SPDX-License-Identifier: GPL-3.0-or-later
// User-space USB transport for MT76x2U adapters, built on IOUSBHost.

#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>
#import <IOKit/usb/USB.h>
#import <IOUSBHost/IOUSBHost.h>
#include <errno.h>
#include <stdatomic.h>

#include "mt_usb.h"



struct mt_usb {
	IOUSBHostInterface *interface;
	IOUSBHostPipe *in[MT_USB_N_IN];
	IOUSBHostPipe *out[MT_USB_N_OUT];
	dispatch_queue_t queue;
	char description[160];
	int speed_mbps;
	_Atomic bool gone;
	_Atomic bool rx_stopping;
	_Atomic int rx_inflight;
	mt_usb_rx_cb rx_cb;
	void *rx_ctx;
	int rx_ep;
};

static int errno_from_ioreturn(IOReturn r)
{
	switch (r) {
	case kIOReturnSuccess:
		return 0;
	case kIOReturnTimeout:
	case kIOUSBTransactionTimeout:
		return -ETIMEDOUT;
	case kIOReturnNoDevice:
	case kIOReturnNotResponding:
	case kIOReturnNotAttached:
		return -ENODEV;
	case kIOReturnAborted:
		return -ECANCELED;
	case kIOUSBPipeStalled:
		return -EPIPE;
	case kIOReturnExclusiveAccess:
		return -EBUSY;
	case kIOReturnNotPermitted:
	case kIOReturnNotPrivileged:
		return -EPERM;
	default:
		return -EIO;
	}
}

static int errno_from_error(mt_usb *u, NSError *e)
{
	int r = errno_from_ioreturn(e ? (IOReturn)e.code : kIOReturnError);

	if (r == -ENODEV)
		atomic_store(&u->gone, true);
	return r;
}

static long registry_number(io_service_t s, CFStringRef key)
{
	long v = -1;
	CFTypeRef ref = IORegistryEntryCreateCFProperty(s, key,
							kCFAllocatorDefault, 0);

	if (ref) {
		if (CFGetTypeID(ref) == CFNumberGetTypeID())
			CFNumberGetValue(ref, kCFNumberLongType, &v);
		CFRelease(ref);
	}
	return v;
}

// A survey currently supports 0e8d:7612. Refuse ambiguous selection.
static int find_device(io_service_t *device, char *message, size_t size)
{
	io_iterator_t it = 0;
	io_service_t entry;
	int count = 0;

	*device = 0;
	kern_return_t kr = IOServiceGetMatchingServices(kIOMainPortDefault,
			IOServiceMatching("IOUSBHostDevice"), &it);
	if (kr != KERN_SUCCESS) {
		snprintf(message, size, "Cannot read the USB registry (0x%x).", kr);
		return -EIO;
	}
	while ((entry = IOIteratorNext(it))) {
		if (registry_number(entry, CFSTR("idVendor")) == 0x0e8d &&
		    registry_number(entry, CFSTR("idProduct")) == 0x7612 && ++count == 1) {
			*device = entry;
		} else {
			IOObjectRelease(entry);
		}
	}
	IOObjectRelease(it);
	if (count == 1)
		return 0;
	if (*device) IOObjectRelease(*device);
	*device = 0;
	snprintf(message, size, "%s", count ? "Several MT7612U adapters are connected. Connect one for Live." :
			     "Connect an MT7612U USB adapter to start Live.");
	return count ? -EINVAL : -ENODEV;
}

static io_service_t find_interface0(io_service_t device)
{
	io_iterator_t it = 0;
	io_service_t s;

	if (IORegistryEntryGetChildIterator(device, kIOServicePlane, &it) !=
	    KERN_SUCCESS)
		return 0;

	while ((s = IOIteratorNext(it))) {
		if (IOObjectConformsTo(s, "IOUSBHostInterface") &&
		    registry_number(s, CFSTR("bInterfaceNumber")) == 0)
			break;
		IOObjectRelease(s);
	}
	IOObjectRelease(it);
	return s;
}

static bool open_pipes(mt_usb *u, char *err, size_t errlen)
{
	const IOUSBConfigurationDescriptor *cfg =
		u->interface.configurationDescriptor;
	const IOUSBInterfaceDescriptor *ifd = u->interface.interfaceDescriptor;
	const IOUSBDescriptorHeader *cur = NULL;
	int n_in = 0, n_out = 0;

	while ((cur = (const IOUSBDescriptorHeader *)
		IOUSBGetNextEndpointDescriptor(cfg, ifd, cur))) {
		const IOUSBEndpointDescriptor *ep =
			(const IOUSBEndpointDescriptor *)cur;
		NSError *e = nil;
		bool is_in = ep->bEndpointAddress & 0x80;

		if ((ep->bmAttributes & 0x03) != 0x02) // bulk only
			continue;
		if (is_in ? n_in >= MT_USB_N_IN : n_out >= MT_USB_N_OUT)
			continue;

		IOUSBHostPipe *pipe = [u->interface
			copyPipeWithAddress:ep->bEndpointAddress error:&e];
		if (!pipe) {
			snprintf(err, errlen, "cannot open endpoint 0x%02x: %s",
				 ep->bEndpointAddress,
				 e.localizedDescription.UTF8String);
			return false;
		}
		if (is_in)
			u->in[n_in++] = pipe;
		else
			u->out[n_out++] = pipe;
	}

	if (n_in != MT_USB_N_IN || n_out != MT_USB_N_OUT) {
		snprintf(err, errlen,
			 "unexpected endpoint layout: %d bulk in, %d bulk out",
			 n_in, n_out);
		return false;
	}
	return true;
}

// An advisory read for the status banner. The exclusive open below arbitrates races.
static bool owner_message(io_service_t service, char *message, size_t size)
{
	if (!service) return false;
	CFTypeRef value = IORegistryEntryCreateCFProperty(service, CFSTR("UsbExclusiveOwner"),
							  kCFAllocatorDefault, 0);
	if (!value) return false;
	char who[256] = "";
	if (CFGetTypeID(value) == CFStringGetTypeID())
		CFStringGetCString(value, who, sizeof(who), kCFStringEncodingUTF8);
	CFRelease(value);
	int pid = 0;
	if (sscanf(who, "pid %d,", &pid) == 1 && pid == getpid())
		return false;
	snprintf(message, size, "USB adapter in use by %s. Release it there, then retry the survey.",
		 *who ? who : "another process");
	return true;
}

// A reset covers the whole device, so inspect every interface on that device.
static bool device_conflict(io_service_t device, char *message, size_t size)
{
	if (owner_message(device, message, size)) return true;
	io_iterator_t it = 0;
	if (IORegistryEntryGetChildIterator(device, kIOServicePlane, &it) != KERN_SUCCESS)
		return false;
	io_service_t child;
	bool busy = false;
	while (!busy && (child = IOIteratorNext(it))) {
		busy = IOObjectConformsTo(child, "IOUSBHostInterface") &&
		       owner_message(child, message, size);
		IOObjectRelease(child);
	}
	IOObjectRelease(it);
	return busy;
}

int survey_usb_status(char *message, size_t size)
{
	io_service_t dev;
	int ret = find_device(&dev, message, size);
	if (ret) return ret;
	bool busy = device_conflict(dev, message, size);
	IOObjectRelease(dev);
	return busy ? -EBUSY : 0;
}

static IOUSBHostInterface *claim(io_service_t intf, dispatch_queue_t queue,
				 IOUSBHostInterestHandler handler, char *err, size_t size)
{
	if (owner_message(intf, err, size)) return nil;
	NSError *error = nil;
	IOUSBHostInterface *iface = [[IOUSBHostInterface alloc] initWithIOService:intf
		options:IOUSBHostObjectInitOptionsNone queue:queue error:&error interestHandler:handler];
	if (!iface && !owner_message(intf, err, size)) {
		if (errno_from_ioreturn((IOReturn)error.code) == -EBUSY)
			snprintf(err, size, "USB adapter in use by another process. Release it, then retry the survey.");
		else
			snprintf(err, size, "Cannot open the USB interface: %s (%s %#x). %s",
				 error.localizedDescription.UTF8String ?: "USB error",
				 error.domain.UTF8String ?: "IOKit", (unsigned int)error.code,
				 error.localizedFailureReason.UTF8String ?: "");
	}
	return iface;
}

// Fresh devices may initially publish no interface. Only configure an
// unconfigured device after obtaining its normal exclusive device handle.
static io_service_t configured_interface(io_service_t dev, char *err, size_t size)
{
	io_service_t intf = find_interface0(dev);
	if (intf) return intf;
	if (device_conflict(dev, err, size)) return 0;
	if (registry_number(dev, CFSTR("kUSBCurrentConfiguration")) <= 0) {
		NSError *error = nil;
		IOUSBHostDevice *device = [[IOUSBHostDevice alloc] initWithIOService:dev
			options:IOUSBHostObjectInitOptionsNone queue:nil error:&error interestHandler:nil];
		BOOL ok = device && [device configureWithValue:1 matchInterfaces:YES error:&error];
		[device destroy];
		if (!ok) {
			if (!device_conflict(dev, err, size))
				snprintf(err, size, "Cannot configure the USB adapter: %s", error.localizedDescription.UTF8String);
			return 0;
		}
	}
	for (int i = 0; i < 50 && !intf; i++) {
		usleep(50000);
		intf = find_interface0(dev);
	}
	if (!intf) snprintf(err, size, "USB interface 0 is unavailable. Reconnect the adapter.");
	return intf;
}

int mt_usb_open(mt_usb **out, char *err, size_t errlen)
{
	@autoreleasepool {
		io_service_t dev;
		int ret = find_device(&dev, err, errlen);
		if (ret) return ret;
		if (device_conflict(dev, err, errlen)) {
			IOObjectRelease(dev);
			return -EBUSY;
		}
		io_service_t intf = configured_interface(dev, err, errlen);
		if (!intf) {
			IOObjectRelease(dev);
			return -EIO;
		}
		// Hold the interface before resetting a warm chip. An occupied interface
		// must never be disturbed. Reopen only the same port after re-enumeration.
		long location = registry_number(dev, CFSTR("locationID"));
		IOUSBHostInterface *guard = claim(intf, nil, nil, err, errlen);
		IOObjectRelease(intf);
		intf = 0;
		if (!guard || location < 0) {
			if (guard) {
				[guard destroy];
				snprintf(err, errlen, "Cannot identify the adapter's USB port.");
			}
			IOObjectRelease(dev);
			return -EIO;
		}
		NSError *error = nil;
		IOUSBHostDevice *device = [[IOUSBHostDevice alloc] initWithIOService:dev
			options:IOUSBHostObjectInitOptionsNone queue:nil error:&error interestHandler:nil];
		uint64_t old_id = 0;
		IORegistryEntryGetRegistryEntryID(dev, &old_id);
		BOOL ok = device && !device_conflict(dev, err, errlen) && [device resetWithError:&error];
		if (!ok && !device_conflict(dev, err, errlen))
			snprintf(err, errlen, "Cannot reset the USB adapter: %s", error.localizedDescription.UTF8String);
		[device destroy];
		[guard destroy];
		IOObjectRelease(dev);
		if (!ok) return -EIO;

		for (int i = 0; i < 100; i++) {
			usleep(50000);
			ret = find_device(&dev, err, errlen);
			if (ret == -ENODEV) continue;
			if (ret) return ret;
			uint64_t id = 0;
			IORegistryEntryGetRegistryEntryID(dev, &id);
			if (registry_number(dev, CFSTR("locationID")) == location && (id != old_id || i >= 20)) {
				if (device_conflict(dev, err, errlen)) {
					IOObjectRelease(dev);
					return -EBUSY;
				}
				intf = configured_interface(dev, err, errlen);
				IOObjectRelease(dev);
				if (!intf) return -EIO;
				break;
			}
			IOObjectRelease(dev);
		}
		if (!intf) {
			snprintf(err, errlen, "The USB adapter did not return after reset. Reconnect it and retry Live.");
			return -ENODEV;
		}
		mt_usb *u = calloc(1, sizeof(*u));
		if (!u) { IOObjectRelease(intf); snprintf(err, errlen, "Out of memory."); return -ENOMEM; }
		u->queue = dispatch_queue_create("wifi-audit.survey.usb", DISPATCH_QUEUE_SERIAL);
		u->interface = claim(intf, u->queue,
			^(IOUSBHostObject *obj, uint32_t type, void *arg) {
				(void)obj; (void)arg;
				if (type == kIOMessageServiceIsTerminated)
					atomic_store(&u->gone, true);
			}, err, errlen);
		IOObjectRelease(intf);
		if (!u->interface || !open_pipes(u, err, errlen)) {
			mt_usb_close(u);
			return -EIO;
		}
		*out = u;
		return 0;
	}
}

void mt_usb_close(mt_usb *u)
{
	if (!u)
		return;
	mt_usb_rx_stop(u);
	for (int i = 0; i < MT_USB_N_OUT; i++) {
		[u->out[i] abortWithOption:IOUSBHostAbortOptionSynchronous error:nil];
		u->out[i] = nil;
	}
	for (int i = 0; i < MT_USB_N_IN; i++)
		u->in[i] = nil;
	[u->interface destroy];
	u->interface = nil;
	// Let completion blocks already on the queue finish before freeing.
	dispatch_sync(u->queue, ^{});
	u->queue = nil;
	free(u);
}

bool mt_usb_gone(const mt_usb *u)
{
	return atomic_load(&((mt_usb *)u)->gone);
}

const char *mt_usb_description(const mt_usb *u)
{
	return u->description;
}

int mt_usb_speed_mbps(const mt_usb *u)
{
	return u->speed_mbps;
}

int mt_usb_control(mt_usb *u, uint8_t type, uint8_t request, uint16_t value,
		   uint16_t index, void *data, uint16_t len, int timeout_ms)
{
	@autoreleasepool {
		IOUSBDeviceRequest req = {
			.bmRequestType = type,
			.bRequest = request,
			.wValue = value,
			.wIndex = index,
			.wLength = len,
		};
		NSMutableData *buf = nil;
		NSUInteger done = 0;
		NSError *e = nil;

		if (atomic_load(&u->gone))
			return -ENODEV;
		if (len)
			buf = (type & 0x80) ?
				[NSMutableData dataWithLength:len] :
				[NSMutableData dataWithBytes:data length:len];

		if (![u->interface sendDeviceRequest:req data:buf
				    bytesTransferred:&done
				   completionTimeout:timeout_ms / 1000.0
					       error:&e])
			return errno_from_error(u, e);

		if ((type & 0x80) && done)
			memcpy(data, buf.bytes, done < len ? done : len);
		return (int)done;
	}
}

static int bulk_sync(mt_usb *u, IOUSBHostPipe *pipe, NSMutableData *buf,
		     int timeout_ms)
{
	NSUInteger done = 0;
	NSError *e = nil;

	if (atomic_load(&u->gone))
		return -ENODEV;
	if (![pipe sendIORequestWithData:buf bytesTransferred:&done
		       completionTimeout:timeout_ms / 1000.0 error:&e]) {
		int ret = errno_from_error(u, e);

		if (ret == -EPIPE)
			[pipe clearStallWithError:nil];
		return ret;
	}
	return (int)done;
}

int mt_usb_bulk_in(mt_usb *u, int ep, void *data, int len, int timeout_ms)
{
	@autoreleasepool {
		NSMutableData *buf = [NSMutableData dataWithLength:len];
		int ret = bulk_sync(u, u->in[ep], buf, timeout_ms);

		if (ret > 0)
			memcpy(data, buf.bytes, ret);
		return ret;
	}
}

int mt_usb_bulk_out(mt_usb *u, int ep, const void *data, int len,
		    int timeout_ms)
{
	@autoreleasepool {
		NSMutableData *buf = [NSMutableData dataWithBytes:data length:len];

		return bulk_sync(u, u->out[ep], buf, timeout_ms);
	}
}

static void rx_submit(mt_usb *u, NSMutableData *buf)
{
	NSError *e = nil;

	if (atomic_load(&u->rx_stopping) || atomic_load(&u->gone))
		return;

	atomic_fetch_add(&u->rx_inflight, 1);
	BOOL ok = [u->in[u->rx_ep] enqueueIORequestWithData:buf
					  completionTimeout:0
						      error:&e
					  completionHandler:^(IOReturn status, NSUInteger n) {
		atomic_fetch_sub(&u->rx_inflight, 1);
		if (status == kIOReturnAborted)
			return;
		if (status == kIOReturnSuccess) {
			if (n)
				u->rx_cb(u->rx_ctx, buf.bytes, n);
		} else if (errno_from_ioreturn(status) == -ENODEV) {
			atomic_store(&u->gone, true);
			return;
		} else {
			[u->in[u->rx_ep] clearStallWithError:nil];
		}
		rx_submit(u, buf);
	}];
	if (!ok) {
		atomic_fetch_sub(&u->rx_inflight, 1);
		errno_from_error(u, e);
	}
}

int mt_usb_rx_start(mt_usb *u, int ep, int nbufs, int bufsize,
		    mt_usb_rx_cb cb, void *ctx)
{
	@autoreleasepool {
		u->rx_ep = ep;
		u->rx_cb = cb;
		u->rx_ctx = ctx;
		atomic_store(&u->rx_stopping, false);

		for (int i = 0; i < nbufs; i++) {
			NSError *e = nil;
			NSMutableData *buf =
				[u->interface ioDataWithCapacity:bufsize error:&e];

			if (!buf)
				return -ENOMEM;
			rx_submit(u, buf);
		}
		return atomic_load(&u->rx_inflight) ? 0 : -EIO;
	}
}

void mt_usb_rx_stop(mt_usb *u)
{
	atomic_store(&u->rx_stopping, true);
	if (!u->in[u->rx_ep])
		return;
	[u->in[u->rx_ep] abortWithOption:IOUSBHostAbortOptionSynchronous error:nil];
	for (int i = 0; i < 100 && atomic_load(&u->rx_inflight); i++)
		usleep(5000);
}
